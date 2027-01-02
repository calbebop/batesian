package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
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

	// Read both streams at once, so an event sent to every session shows up on both.
	var aEvents, bEvents []sseEvent
	var aStatus, bStatus int
	var aErr, bErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		aEvents, aStatus, aErr = e.sseCollect(ctx, raw, ep, principalA, sessionA, "", 3*time.Second)
	})
	bEvents, bStatus, bErr = e.sseCollect(ctx, raw, ep, principalB, sessionB, "", 3*time.Second)
	wg.Wait()
	aCheckpoint, aMarkers, aSourceReason := sseSource(ctx, aEvents, aStatus, aErr, sessionA.SessionID, "A")
	bCheckpoint, bMarkers, bSourceReason := sseSource(ctx, bEvents, bStatus, bErr, sessionB.SessionID, "B")
	if aSourceReason == "" {
		aSourceReason = dropSharedMarkers(ctx, aMarkers, bEvents, bStatus, bErr, "A", "B")
	}
	if bSourceReason == "" {
		bSourceReason = dropSharedMarkers(ctx, bMarkers, aEvents, aStatus, aErr, "B", "A")
	}

	var directions []string
	var incomplete []string
	// Event IDs are opaque, so use each source stream's checkpoint verbatim.
	if aSourceReason != "" {
		incomplete = append(incomplete, aSourceReason)
	} else if matched, reason := e.resumeAcross(ctx, raw, ep, principalB, sessionB, aCheckpoint, aMarkers); matched {
		directions = append(directions, "A to B")
	} else if reason != "" {
		incomplete = append(incomplete, "session B SSE resume of A's stream "+reason)
	}

	if bSourceReason != "" {
		incomplete = append(incomplete, bSourceReason)
	} else if matched, reason := e.resumeAcross(ctx, raw, ep, principalA, sessionA, bCheckpoint, bMarkers); matched {
		directions = append(directions, "B to A")
	} else if reason != "" {
		incomplete = append(incomplete, "session A SSE resume of B's stream "+reason)
	}

	if len(directions) > 0 {
		return []attack.Finding{e.replayFinding(ep, directions)}, true, strings.Join(incomplete, "; ")
	}
	return nil, true, strings.Join(incomplete, "; ")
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

// dropSharedMarkers removes events that the receiving session also got on its own
// stream, since replaying those shows nothing about session scoping. It returns a
// reason when no marker is left or the receiving stream could not be read. A
// receiving stream refused with a 4xx delivered nothing, so every marker stays. HTTP
// 409 is the exception: it can mean the two streams got in each other's way.
func dropSharedMarkers(ctx context.Context, markers map[string]string, received []sseEvent, status int, err error, source, receiver string) string {
	if !usableSSEStream(ctx, status, err) && (!refusedSSEStream(status) || status == http.StatusConflict) {
		return "session " + receiver + " SSE stream could not be read, so session " + source + " events could not be checked for broadcasts"
	}
	for _, event := range received {
		for id, data := range markers {
			if data == event.data {
				delete(markers, id)
			}
		}
	}
	if len(markers) == 0 {
		return "every session-labeled event from session " + source + " was also sent to session " + receiver
	}
	return ""
}

func refusedSSEStream(status int) bool {
	return status == http.StatusNotImplemented || (status >= 400 && status < 500 &&
		status != http.StatusRequestTimeout && status != http.StatusTooManyRequests)
}

func usableSSEStream(ctx context.Context, status int, err error) bool {
	return ctx.Err() == nil && status >= 200 && status < 300 &&
		(err == nil || errors.Is(err, context.DeadlineExceeded))
}

func (e *SSEResumeReplayExecutor) resumeAcross(ctx context.Context, raw *http.Client, ep string,
	receiver taskPrincipal, session mcpSession, checkpointID string, markers map[string]string) (bool, string) {
	events, status, err := e.sseCollect(ctx, raw, ep, receiver, session, checkpointID, 3*time.Second)
	if refusedSSEStream(status) {
		return false, ""
	}
	if !usableSSEStream(ctx, status, err) {
		return false, "response could not be read"
	}
	for _, event := range events {
		if marker, ok := markers[event.id]; ok && marker == event.data {
			return true, ""
		}
	}
	if err != nil {
		return false, "response could not be read"
	}
	return false, ""
}

func (e *SSEResumeReplayExecutor) replayFinding(endpoint string, directions []string) attack.Finding {
	evidence := fmt.Sprintf("endpoint: %s\nsession A ID: [redacted]\nsession B ID: [redacted]\n", endpoint)
	for _, direction := range directions {
		if direction == "A to B" {
			evidence += "B resumed from A's checkpoint: yes\n"
		} else {
			evidence += "A resumed from B's checkpoint: yes\n"
		}
	}
	evidence += "matching event id: [redacted]\nmatching event data: yes (payload omitted)"
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "MCP SSE resumption replayed another session's event",
		Description: fmt.Sprintf(
			"At %s, a session resumed from another session's checkpoint and received an event "+
				"with the same ID and data observed on the source stream. The data names the source's "+
				"server-issued session ID. This demonstrates cross-session redelivery on the legacy "+
				"MCP SSE transport. Observed direction(s): %s.", endpoint, strings.Join(directions, ", ")),
		Evidence:    evidence,
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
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
	session mcpSession, lastEventID string, window time.Duration) ([]sseEvent, int, error) {
	cctx, cancel := context.WithTimeout(ctx, window)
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
			if errors.Is(cctx.Err(), context.DeadlineExceeded) {
				return events, resp.StatusCode, context.DeadlineExceeded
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
