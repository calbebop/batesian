package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/sse"
)

// SSEResumeReplayExecutor checks whether SSE resumption leaks events across
// MCP sessions. It reads event IDs through a raw HTTP client.
type SSEResumeReplayExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-sse-resume-replay", func(rc attack.RuleContext) attack.Executor {
		return NewSSEResumeReplayExecutor(rc)
	})
}

func NewSSEResumeReplayExecutor(r attack.RuleContext) *SSEResumeReplayExecutor {
	return &SSEResumeReplayExecutor{rule: r}
}

type sseEvent struct{ id, data string }

const (
	maxSSECollectBytes  = 4 << 20
	maxSSECollectEvents = 256
)

// errSSEWindowComplete means a valid stream stayed readable for the whole window.
var errSSEWindowComplete = errors.New("SSE collection window completed")

func (e *SSEResumeReplayExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewUnauthHTTPClient(opts, vars)
	raw := rawSSEClient(opts)

	principalA := taskPrincipal{token: opts.Token}
	principalB := principalA
	if len(opts.Principals) > 0 {
		var err error
		principalA, err = configuredTaskPrincipal(opts.Principals[0])
		if err != nil {
			return nil, err
		}
		principalB = principalA
	}
	if len(opts.Principals) > 1 {
		var err error
		principalB, err = configuredTaskPrincipal(opts.Principals[1])
		if err != nil {
			return nil, err
		}
	}

	var observed initObservation
	var incomplete string
	findings, err := probeCandidates(vars.BaseURL, func(ep string) ([]attack.Finding, bool) {
		result, reached, reason := e.probe(ctx, client, raw, ep, principalA, principalB, &observed)
		if reached {
			incomplete = reason
		}
		return result, reached
	})
	if errors.Is(err, attack.ErrInconclusive) && observed.rank > rankNothing {
		return nil, inconclusive(handshakeRefusal{observed.reason})
	}
	if err != nil {
		return findings, err
	}
	if incomplete != "" {
		return findings, fmt.Errorf("%w: %s", attack.ErrInconclusive, incomplete)
	}
	return findings, nil
}

func (e *SSEResumeReplayExecutor) probe(ctx context.Context, client *attack.HTTPClient, raw *http.Client, ep string, principalA, principalB taskPrincipal,
	observed *initObservation) ([]attack.Finding, bool, string) {
	sessionA, ok, resp, setupReason := e.initialize(ctx, client, ep, principalA)
	defer closeSSEResumeSession(ctx, client, sessionA, principalA)
	if setupReason != "" {
		return nil, true, "session A " + setupReason
	}
	if !ok {
		if resp != nil {
			observed.observe(classifyInitFailure(ep, len(principalIdentityHeaders(principalA)) != 0, resp))
		}
		return nil, false, "" // not a responsive MCP endpoint
	}
	if sessionA.SessionID == "" {
		return nil, true, "the server issued no session ID for the replay comparison"
	}

	// Capture A before creating B: some servers replace the previous session.
	// Sequential reads also work when a principal can open only one stream.
	aEvents, aStatus, aErr := e.sseCollect(ctx, raw, ep, principalA, sessionA, "")
	aCheckpoint, aMarkers, aSourceReason := sseSource(ctx, aEvents, aStatus, aErr, sessionA.SessionID, "A")

	sessionB, ok, _, setupReason := e.initialize(ctx, client, ep, principalB)
	if sessionB.SessionID != sessionA.SessionID {
		defer closeSSEResumeSession(ctx, client, sessionB, principalB)
	}
	if setupReason != "" {
		return nil, true, "session B " + setupReason
	}
	if !ok || sessionB.SessionID == "" || sessionB.SessionID == sessionA.SessionID {
		return nil, true, "a second distinct session was not established"
	}

	bEvents, bStatus, bErr := e.sseCollect(ctx, raw, ep, principalB, sessionB, "")
	bCheckpoint, bMarkers, bSourceReason := sseSource(ctx, bEvents, bStatus, bErr, sessionB.SessionID, "B")

	var confirmed, indicators []string
	var incomplete []string
	// Event IDs are opaque, so use each source stream's checkpoint verbatim.
	for _, direction := range []struct {
		source, receiver, checkpoint, sourceReason string
		principal                                  taskPrincipal
		session                                    mcpSession
		markers                                    map[string]string
		received                                   []sseEvent
		receivedComplete                           bool
	}{
		{"A", "B", aCheckpoint, aSourceReason, principalB, sessionB, aMarkers, bEvents, completeSSEControl(ctx, bEvents, bStatus, bErr)},
		{"B", "A", bCheckpoint, bSourceReason, principalA, sessionA, bMarkers, aEvents, completeSSEControl(ctx, aEvents, aStatus, aErr)},
	} {
		if direction.sourceReason != "" {
			incomplete = append(incomplete, direction.sourceReason)
			continue
		}
		matched, controlled, reason := e.resumeAcross(ctx, raw, ep, direction.principal, direction.session,
			direction.checkpoint, direction.markers, direction.received, direction.receivedComplete)
		if matched {
			if controlled {
				confirmed = append(confirmed, direction.source+" to "+direction.receiver)
			} else {
				indicators = append(indicators, direction.source+" to "+direction.receiver)
			}
		}
		if reason != "" {
			incomplete = append(incomplete, "session "+direction.receiver+" SSE resume of "+direction.source+"'s stream "+reason)
		}
	}

	var findings []attack.Finding
	if len(confirmed) > 0 {
		findings = append(findings, e.replayFinding(ep, confirmed, true))
	}
	if len(indicators) > 0 {
		findings = append(findings, e.replayFinding(ep, indicators, false))
	}
	return findings, true, strings.Join(incomplete, "; ")
}

func sseSource(ctx context.Context, events []sseEvent, status int, err error, sessionID, label string) (string, map[string]string, string) {
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed ||
		status == http.StatusNotAcceptable || status == http.StatusNotImplemented {
		return "", nil, "the server exposed no SSE stream for session " + label
	}
	if !usableSSEStream(ctx, status, err) {
		return "", nil, "session " + label + " SSE stream could not be read"
	}
	checkpoint, markers := resumeCheckpoint(events, sessionID)
	if checkpoint == "" || len(markers) == 0 {
		return "", nil, "session " + label + " stream supplied no checkpoint and later session-labeled event to compare"
	}
	return checkpoint, markers, ""
}

func refusedSSEStream(status int) bool {
	return status == http.StatusNotImplemented || (status >= 400 && status < 500 &&
		status != http.StatusRequestTimeout && status != http.StatusTooManyRequests)
}

func usableSSEStream(ctx context.Context, status int, err error) bool {
	return ctx.Err() == nil && status >= 200 && status < 300 &&
		(err == nil || errors.Is(err, errSSEWindowComplete))
}

func completeSSEControl(ctx context.Context, events []sseEvent, status int, err error) bool {
	return usableSSEStream(ctx, status, err) &&
		(len(events) > 0 || errors.Is(err, errSSEWindowComplete))
}

func (e *SSEResumeReplayExecutor) resumeAcross(ctx context.Context, raw *http.Client, ep string,
	receiver taskPrincipal, session mcpSession, checkpointID string, markers map[string]string, received []sseEvent, receivedComplete bool) (bool, bool, string) {
	// An earlier sample can miss a public event. Check the receiver again after
	// source capture, without a checkpoint, before attributing delivery to replay.
	control, controlStatus, controlErr := e.sseCollect(ctx, raw, ep, receiver, session, "")
	controlComplete := completeSSEControl(ctx, control, controlStatus, controlErr)
	var reasons []string
	if !receivedComplete {
		reasons = append(reasons, "initial receiving stream did not complete")
	}
	if !controlComplete {
		reasons = append(reasons, "control without Last-Event-ID did not complete")
	}
	shared := make(map[string]bool)
	for _, event := range received {
		shared[event.data] = true
	}
	for _, event := range control {
		shared[event.data] = true
	}

	// A failed control must not suppress a potentially useful replay observation.
	events, status, err := e.sseCollect(ctx, raw, ep, receiver, session, checkpointID)
	if status == http.StatusConflict || status == http.StatusNotFound {
		reasons = append(reasons, "response did not establish a live, available receiving session")
		return false, false, strings.Join(reasons, "; ")
	}
	if refusedSSEStream(status) {
		return false, false, strings.Join(reasons, "; ")
	}

	var matched, privateMatch bool
	for _, event := range events {
		if marker, ok := markers[event.id]; ok && marker == event.data {
			matched = true
			if !shared[event.data] {
				privateMatch = true
			}
		}
	}
	if !usableSSEStream(ctx, status, err) || (!matched && err != nil) {
		reasons = append(reasons, "response could not be read completely")
	}
	if matched && !privateMatch {
		reasons = append(reasons, "matching data also appeared without Last-Event-ID")
	}
	return matched, receivedComplete && controlComplete && privateMatch, strings.Join(reasons, "; ")
}

func (e *SSEResumeReplayExecutor) replayFinding(endpoint string, directions []string, confirmed bool) attack.Finding {
	endpoint = attack.RedactURL(endpoint)
	evidence := fmt.Sprintf("endpoint: %s\nsession A ID: [redacted]\nsession B ID: [redacted]\n", endpoint)
	for _, direction := range directions {
		if direction == "A to B" {
			evidence += "B resumed from A's checkpoint: yes\n"
		} else {
			evidence += "A resumed from B's checkpoint: yes\n"
		}
	}
	evidence += "matching event id: [redacted]\nmatching event data: yes (payload omitted)\n" +
		"sampling limitation: cannot distinguish broadcasts sent only while the receiver was disconnected"
	finding := attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "medium",
		Confidence: attack.RiskIndicator,
		Title:      "MCP SSE resume returned a matching session-labeled event",
		Description: "A resume request returned the same event ID and data seen on the source stream. " +
			"A receiving control was incomplete or also carried the matching data. " +
			"Manual verification is required. Observed direction(s): " + strings.Join(directions, ", ") + ".",
		Evidence:    evidence,
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
	if confirmed {
		finding.Severity = "high"
		finding.Confidence = attack.ConfirmedExploit
		finding.Title = "MCP SSE resumption replayed another session's event"
		finding.Description = "A resume request returned the same event ID and data seen on the source stream. " +
			"The receiver's initial and fresh streams completed without that data. " +
			"Observed direction(s): " + strings.Join(directions, ", ") + "."
	}
	return finding
}

// initialize opens a session and reports incomplete notification setup separately.
func (e *SSEResumeReplayExecutor) initialize(ctx context.Context, client *attack.HTTPClient, ep string, principal taskPrincipal) (mcpSession, bool, *attack.Response, string) {
	headers := map[string]string{}
	attachPrincipal(headers, principal)
	resp, err := client.POST(ctx, ep, headers, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": latestStable,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"clientInfo":      map[string]interface{}{"name": "batesian", "version": "1.0"},
		},
	})
	if err != nil {
		return mcpSession{}, false, nil, ""
	}
	if resp == nil {
		return mcpSession{}, false, nil, ""
	}
	session := mcpSession{
		Endpoint: ep, Era: EraLegacy, SessionID: resp.Headers.Get("Mcp-Session-Id"),
		ProtocolVersion: negotiatedVersionOr(resp.Body, latestStable),
	}
	if !resp.IsSuccess() || !initializeSucceeded(resp.Body) {
		return session, false, resp, ""
	}
	if session.SessionID == "" {
		return session, true, resp, ""
	}
	inited := sseResumeHeaders(session, principal)
	initialized, initErr := client.POST(ctx, ep, inited, map[string]interface{}{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if initErr != nil || initialized == nil || !initialized.IsSuccess() {
		return session, false, resp, "initialized notification failed"
	}
	if _, rejected := jsonRPCErrorCode(initialized.Body); rejected {
		return session, false, resp, "initialized notification failed"
	}
	return session, true, resp, ""
}

func sseResumeHeaders(session mcpSession, principal taskPrincipal) map[string]string {
	headers := map[string]string{}
	attachPrincipal(headers, principal)
	for name, value := range session.header() {
		headers[name] = value
	}
	return headers
}

func closeSSEResumeSession(ctx context.Context, client *attack.HTTPClient, session mcpSession, principal taskPrincipal) {
	closeLegacySessionsWith(ctx, client, []mcpSession{session}, func(headers map[string]string) {
		for name, value := range sseResumeHeaders(session, principal) {
			headers[name] = value
		}
	})
}

// sseCollect issues a GET for an SSE stream and returns the events read within
// the window. It uses a raw client so it can read the per-event `id:` lines.
func (e *SSEResumeReplayExecutor) sseCollect(ctx context.Context, client *http.Client, url string, principal taskPrincipal,
	session mcpSession, lastEventID string) ([]sseEvent, int, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	for name, value := range sseResumeHeaders(session, principal) {
		req.Header.Set(name, value)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", "batesian/"+attack.Version+" (https://github.com/calbebop/batesian)")
	req.Header.Del("Last-Event-ID")
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := client.Do(req)
	if err != nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, resp.StatusCode, nil
	}
	if !sse.IsEventStreamContentType(resp.Header.Get("Content-Type")) {
		return nil, resp.StatusCode, fmt.Errorf("unexpected SSE content type")
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxSSECollectBytes + 1}
	rd := sse.NewReader(limited)
	var events []sseEvent
	for {
		ev, err := rd.Next()
		if err != nil {
			if ctx.Err() != nil {
				return events, resp.StatusCode, ctx.Err()
			}
			if limited.N == 0 {
				return events, resp.StatusCode, fmt.Errorf("SSE stream exceeded %d-byte collection limit", maxSSECollectBytes)
			}
			if errors.Is(cctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded) {
				return events, resp.StatusCode, errSSEWindowComplete
			}
			if errors.Is(err, io.EOF) {
				break
			}
			return events, resp.StatusCode, err
		}
		if ctx.Err() != nil {
			return events, resp.StatusCode, ctx.Err()
		}
		if len(events) == maxSSECollectEvents {
			return events, resp.StatusCode, fmt.Errorf("SSE stream exceeded %d-event collection limit", maxSSECollectEvents)
		}
		events = append(events, sseEvent{id: ev.ID, data: ev.Data})
	}
	return events, resp.StatusCode, nil
}

func rawSSEClient(opts attack.Options) *http.Client {
	return &http.Client{
		Timeout:   attack.HTTPTimeout(opts),
		Transport: attack.Transport(opts),
		// Match the shared scan client: do not follow redirects. The SSE GET
		// must hit the stream endpoint the rule selected, not whatever a 3xx
		// would bounce it to.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// resumeCheckpoint keeps later id-bearing events that name session A.
func resumeCheckpoint(events []sseEvent, sessionID string) (checkpointID string, markers map[string]string) {
	markers = map[string]string{}
	idx := -1
	for i, ev := range events {
		if ev.id != "" {
			idx = i
			break
		}
	}
	if idx == -1 {
		return "", markers
	}
	for _, ev := range events[idx+1:] {
		if ev.id != "" && eventNamesSession(ev.data, sessionID) {
			markers[ev.id] = ev.data
		}
	}
	return events[idx].id, markers
}

func eventNamesSession(data, sessionID string) bool {
	var value interface{}
	if json.Unmarshal([]byte(data), &value) != nil {
		return false
	}
	var matches func(interface{}) bool
	matches = func(v interface{}) bool {
		switch item := v.(type) {
		case []interface{}:
			for _, child := range item {
				if matches(child) {
					return true
				}
			}
		case map[string]interface{}:
			for key, child := range item {
				field := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", ""), "_", ""))
				if field == "sid" || field == "session" || field == "sessionid" || field == "mcpsessionid" {
					if id, ok := child.(string); ok && id == sessionID {
						return true
					}
				}
				if matches(child) {
					return true
				}
			}
		}
		return false
	}
	return matches(value)
}
