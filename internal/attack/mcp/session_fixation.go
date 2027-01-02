package mcp

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// SessionFixationExecutor tests whether an MCP server adopts a CLIENT-supplied
// Mcp-Session-Id instead of minting one server-side (rule mcp-session-fixation-001).
//
// The Streamable HTTP transport requires the server to assign the session id at
// initialize and to reject an unrecognized id with HTTP 404. A server that
// instead trusts a client-chosen id is vulnerable to session fixation (CWE-384).
//
// Confirming this honestly requires distinguishing a fixation-prone server from
// one that simply does not track sessions at all (which accepts any header). The
// executor uses a control: it confirms only when the attacker-chosen id is
// accepted as a live session WHILE a different, never-initialized random id is
// rejected - proving the server does enforce sessions yet trusted a
// client-supplied identifier.
//
// It implements attack.ChainExecutor: when a second principal is configured it
// adds a cross-principal hop (a different identity borrowing the pre-seeded
// session) and publishes the fixed session id to the Blackboard for downstream
// rules.
type SessionFixationExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-session-fixation", func(rc attack.RuleContext) attack.Executor {
		return NewSessionFixationExecutor(rc)
	})
}

func NewSessionFixationExecutor(r attack.RuleContext) *SessionFixationExecutor {
	return &SessionFixationExecutor{rule: r}
}

// Produces declares the artifact kinds this rule may publish.
func (e *SessionFixationExecutor) Produces() []attack.ArtifactKind {
	return []attack.ArtifactKind{attack.ArtifactSession}
}

// Requires declares no upstream dependencies - this rule is a producer.
func (e *SessionFixationExecutor) Requires() []attack.ArtifactKind { return nil }

// Execute satisfies attack.Executor by running the chained logic against a
// throwaway blackboard, so the rule still works outside the engine.
func (e *SessionFixationExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	bb := attack.NewBlackboard()
	defer bb.Close()
	return e.ExecuteChained(ctx, target, opts, bb)
}

// ExecuteChained runs the session-fixation check.
func (e *SessionFixationExecutor) ExecuteChained(ctx context.Context, target string, opts attack.Options, bb *attack.Blackboard) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewHTTPClient(opts, vars)

	fixed := "batesian-fixed-" + vars.RandID
	unseeded := "batesian-fixed-" + attack.NewVars(target, opts.OOBListenerURL).RandID

	// Reachability is established with an ordinary handshake, separately from
	// the attack. A server that refuses the seeded id at initialize is the
	// defence this rule tests for, and reading that refusal as "nothing here"
	// made the rule report inconclusive against exactly the servers it covers:
	// the reference implementation answers the seeded initialize with
	// HTTP 400 -32000 "Bad Request: No valid session ID provided", while a
	// plain initialize on the same endpoint returns 200 and a session id.
	//
	// Going through initializeMCP also gives this rule era detection, so a
	// modern-era target is reported as speaking an unsupported protocol version
	// rather than as unreachable.
	session, err := initializeMCP(ctx, client, vars.BaseURL)
	if err != nil {
		return nil, inconclusive(err)
	}
	defer closeLegacySessions(ctx, client, []mcpSession{session})
	ep := session.Endpoint

	// Step 1: initialize again, this time presenting a client-chosen session id.
	seeded, verdict := e.initWithSession(ctx, client, ep, fixed)
	seeded.Era = EraLegacy
	keepSeeded := false
	defer func() {
		if !keepSeeded {
			closeLegacySessions(ctx, client, []mcpSession{seeded})
		}
	}()
	switch verdict {
	case accessRefused:
		return nil, nil
	case accessUndetermined:
		return nil, fmt.Errorf("%w: initialize with a client-chosen session id at %s returned neither a session nor a session refusal",
			attack.ErrInconclusive, ep)
	}
	// Discriminator: the server returned its OWN session id, ignoring the
	// supplied one. That is the correct, secure behavior - no finding.
	if seeded.SessionID != "" && seeded.SessionID != fixed {
		return nil, nil
	}
	echoed := seeded.SessionID == fixed
	seeded.SessionID = fixed

	initialized, initErr := client.POST(ctx, ep, seeded.header(), map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if initErr != nil || initialized == nil || !initialized.IsSuccess() {
		return nil, fmt.Errorf("%w: notifications/initialized for the client-chosen session at %s did not complete",
			attack.ErrInconclusive, ep)
	}
	if isJSONRPCError(initialized.BodyString()) {
		return nil, fmt.Errorf("%w: notifications/initialized for the client-chosen session at %s returned a JSON-RPC error",
			attack.ErrInconclusive, ep)
	}

	// Step 2: present the attacker-chosen id on a follow-up call.
	switch e.sessionAccepted(ctx, client, seeded, nil, false, false) {
	case accessRefused:
		return nil, nil // server did not adopt the pre-seeded id - secure
	case accessUndetermined:
		reason := "the follow-up call presenting the client-chosen session id returned neither a tool listing nor a session refusal"
		return nil, fmt.Errorf("%w: %s at %s", attack.ErrInconclusive, reason, ep)
	}

	// Step 3 (control): a never-initialized random id. A spec-compliant server
	// rejects it (404). If it is ALSO accepted, the server tracks no sessions at
	// all - not fixation - so suppress.
	unissued := seeded
	unissued.SessionID = unseeded
	switch e.sessionAccepted(ctx, client, unissued, nil, true, false) {
	case accessGranted:
		return nil, nil
	case accessUndetermined:
		reason := "the never-initialized control returned neither a tool listing nor a session refusal"
		if !echoed {
			return nil, fmt.Errorf("%w: %s at %s", attack.ErrInconclusive, reason, ep)
		}
		finding := incompleteSessionFinding(e.rule, ep,
			"tools/list with the client-chosen session id returned a tool listing", reason)
		return []attack.Finding{finding}, fmt.Errorf("%w: %s at %s", attack.ErrInconclusive, reason, ep)
	}

	// Confirmed: sessions ARE enforced (unseeded id rejected) yet the server
	// adopted the client-supplied id.
	bb.Publish(attack.Artifact{Kind: attack.ArtifactSession, Value: fixed, Producer: e.rule.ID})
	bb.DeferCleanup(func() { closeLegacySessions(ctx, client, []mcpSession{seeded}) })
	keepSeeded = true

	chain := []attack.ChainStep{
		{Hop: 1, Action: "initialize with a client-chosen Mcp-Session-Id", Outcome: "server adopted the client-supplied session id"},
		{Hop: 2, Action: "call tools/list presenting the pre-seeded id", Outcome: "accepted as an established session"},
		{Hop: 3, Action: "call tools/list presenting an un-initialized random id", Outcome: "rejected - server does enforce sessions"},
	}

	crossPrincipal := ""
	crossPrincipalResult := ""
	var crossPrincipalErr error
	if p, ok := crossPrincipalFor(opts); ok {
		o := opts
		o.Token = p.Token
		pClient := attack.NewHTTPClient(o, vars)
		switch e.sessionAccepted(ctx, pClient, seeded, p.Headers, true, true) {
		case accessGranted:
			crossPrincipal = p.Name
			chain = append(chain, attack.ChainStep{
				Hop:       4,
				Principal: p.Name,
				Action:    "present the pre-seeded id as a different principal",
				Outcome:   "accepted - borrowed the fixed session across principals",
			})
		case accessRefused:
			crossPrincipalResult = fmt.Sprintf("cross-principal borrow (%s): refused", p.Name)
		case accessUndetermined:
			crossPrincipalResult = fmt.Sprintf("cross-principal borrow (%s): unobserved", p.Name)
			crossPrincipalErr = fmt.Errorf("%w: cross-principal session check returned no verdict", attack.ErrInconclusive)
		}
	}

	finding := e.finding(ep, crossPrincipal, chain)
	if crossPrincipalResult != "" {
		finding.Evidence += "\n" + crossPrincipalResult
	}
	return []attack.Finding{finding}, crossPrincipalErr
}

// initWithSession distinguishes an explicit session refusal from an unknown outcome.
func (e *SessionFixationExecutor) initWithSession(ctx context.Context, client *attack.HTTPClient, endpoint, supplied string) (mcpSession, accessVerdict) {
	resp, err := client.POST(ctx, endpoint, map[string]string{"Mcp-Session-Id": supplied}, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": latestStable,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"clientInfo":      map[string]interface{}{"name": "batesian", "version": "1.0"},
		},
	})
	if resp == nil {
		return mcpSession{}, accessUndetermined
	}
	session := mcpSession{
		Endpoint: endpoint, SessionID: resp.Headers.Get("Mcp-Session-Id"),
		ProtocolVersion: negotiatedVersionOr(resp.Body, latestStable),
	}
	if err != nil {
		return session, accessUndetermined
	}
	if !resp.IsSuccess() || !initializeSucceeded(resp.Body) {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden ||
			sessionRefusalResponse(resp, 1) || sessionPlainTextRefusal(resp) {
			return session, accessRefused
		}
		return session, accessUndetermined
	}
	return session, accessGranted
}

// Keep the principal rule's existing refusal semantics.
func sessionRefusalError(body []byte) bool {
	if _, ok := jsonRPCErrorCode(body); !ok {
		return false
	}
	message := strings.ToLower(jsonRPCErrorMessage(body))
	return strings.Contains(message, "invalid session") || strings.Contains(message, "unknown session") ||
		strings.Contains(message, "unrecognized session") || strings.Contains(message, "session not found") ||
		strings.Contains(message, "no valid session") || strings.Contains(message, "not initialized")
}

func sessionRefusalMessage(message string, allowServer bool) bool {
	message = strings.ToLower(strings.TrimSpace(message))
	if allowServer && strings.TrimPrefix(message, "bad request: ") == "server not initialized" {
		return true
	}
	return strings.Contains(message, "invalid session") || strings.Contains(message, "unknown session") ||
		strings.Contains(message, "unrecognized session") || strings.Contains(message, "session not found") ||
		strings.Contains(message, "no valid session") || strings.Contains(message, "session not initialized") ||
		strings.Contains(message, "session is not initialized") || strings.Contains(message, "missing session id") ||
		strings.Contains(message, "mcp-session-id header is required") ||
		strings.Contains(message, "session id is required") || strings.Contains(message, "mcp-session-id header is missing") ||
		strings.Contains(message, "session does not exist") ||
		strings.Contains(message, "missing mcp-session-id") || strings.Contains(message, "session id required") ||
		strings.Contains(message, "is invalid during session initialization") ||
		strings.Contains(message, "a new session can only be created by an initialize request")
}

// Session refusals also accept the Python SDK's fixed "server-error" ID.
func sessionRefusalResponse(resp *attack.Response, expectedID int) bool {
	if !sessionResponseStatus(resp) {
		return false
	}
	if code, ok := jsonRPCErrorCode(resp.Body); !ok || code == -32603 {
		return false
	}
	if !sessionRefusalMessage(jsonRPCErrorMessage(resp.Body), resp.StatusCode >= 400) {
		return false
	}
	body, ok := parseResponseBody(resp.Body)
	if !ok || body["id"] != nil && !matchesRPCID(body, expectedID) && !matchesRPCStringID(body, "server-error") {
		return false
	}
	if _, exists := body["id"]; !exists {
		body["id"] = nil
	}
	return validRPCError(body)
}

// Plain text counts only for short session refusals.
func sessionPlainTextRefusal(resp *attack.Response) bool {
	if !sessionResponseStatus(resp) || resp.StatusCode < 400 || len(resp.Body) > 512 {
		return false
	}
	contentType, _, _ := strings.Cut(resp.Headers.Get("Content-Type"), ";")
	if contentType != "" && !strings.EqualFold(strings.TrimSpace(contentType), "text/plain") {
		return false
	}
	message := strings.TrimSpace(string(resp.Body))
	if strings.ContainsAny(message, "{}[]<>\r\n\"") {
		return false
	}
	return sessionRefusalMessage(message, true)
}

// sessionResponseStatus excludes timeouts, rate limits, and server failures.
func sessionResponseStatus(resp *attack.Response) bool {
	return resp.IsSuccess() || resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests
}

// Internal errors cannot establish a denial in the replay or fixation checks.
// Explicit HTTP authentication denials take precedence.
func sessionInternalFailure(resp *attack.Response) bool {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false
	}
	code, _ := jsonRPCErrorCode(resp.Body)
	return code == -32603
}

var sessionTechnicalFailure = regexp.MustCompile(`(?i)\b(unavailable|unreachable|not reachable|not responding|timed out|timeout|` +
	`(could not|cannot|unable to) (be reached|reach)|connection (error|failed|failure|refused|reset|closed)|` +
	`(backend|service|server|system|provider) (failed|failure|error|is down|down)|5[0-9]{2}|rate[ -]?limit(ed|s|ing)?)\b`)

// Backend failures are not credential refusals, whatever the RPC code.
func sessionBackendFailure(resp *attack.Response) bool {
	if resp == nil || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false
	}
	return sessionTechnicalFailure.MatchString(strings.Join(strings.Fields(jsonRPCErrorMessage(resp.Body)), " "))
}

var sessionClearAuthRefusal = regexp.MustCompile(`(?i)\b(unauthorized|unauthenticated|not (authorized|authenticated)|` +
	`(authentication|authorization) (required|failed)|login required|forbidden|permission denied|access denied|` +
	`(invalid|missing) (bearer )?(tokens?|credentials?|api[ -]?keys?)|missing authorization header|` +
	`(tokens?|credentials?|api[ -]?keys?) (is |are )?required|requires? (a |an )?(valid )?(bearer )?(tokens?|credentials?|api[ -]?keys?))\b`)

// Without an HTTP denial, a matching auth error must clearly refuse the request.
// Auth terminology or an expired token alone does not establish a denial.
func sessionAuthRefusal(resp *attack.Response, expectedID int) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return true
	}
	body, ok := parseResponseBody(resp.Body)
	message := strings.Join(strings.Fields(jsonRPCErrorMessage(resp.Body)), " ")
	return sessionResponseStatus(resp) && ok && matchesRPCID(body, expectedID) && validRPCError(body) &&
		sessionClearAuthRefusal.MatchString(message) && !sessionBackendFailure(resp)
}

// sessionAccepted reports whether a follow-up call presenting sessionID is
// accepted as a valid session. An unrecognized session yields HTTP 404. A 2xx
// response needs a matching tool listing; an empty result or an unrelated error
// proves nothing.
func (e *SessionFixationExecutor) sessionAccepted(ctx context.Context, client *attack.HTTPClient, session mcpSession, extraHeaders map[string]string, allowAuthRefusal, crossPrincipal bool) accessVerdict {
	headers := session.header()
	for k, v := range extraHeaders {
		headers[k] = v
	}
	resp, err := client.POST(ctx, session.Endpoint, headers, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
		"params":  map[string]interface{}{},
	})
	if err != nil || resp == nil {
		return accessUndetermined
	}
	// Session checks honor HTTP 404 even with an internal-error body.
	if resp.StatusCode == http.StatusNotFound {
		code, _ := jsonRPCErrorCode(resp.Body)
		if !crossPrincipal || code != -32603 {
			return accessRefused
		}
	}
	if sessionInternalFailure(resp) {
		return accessUndetermined
	}
	// The control uses the credential that already worked with the chosen ID.
	// The first follow-up cannot draw that conclusion from an auth status.
	if sessionRefusalResponse(resp, 2) || allowAuthRefusal &&
		(sessionAuthRefusal(resp, 2) || sessionPlainTextRefusal(resp)) {
		return accessRefused
	}
	response, parsed := parseResponseBody(resp.Body)
	if resp.IsSuccess() && parsed && matchesRPCID(response, 2) && validRPCResult(response) && hasToolListing(response) {
		return accessGranted
	}
	return accessUndetermined
}

// finding builds the confirmed session-fixation finding.
func (e *SessionFixationExecutor) finding(endpoint, crossPrincipal string, chain []attack.ChainStep) attack.Finding {
	desc := fmt.Sprintf(
		"POST %s adopted a client-supplied Mcp-Session-Id as a live session: a "+
			"follow-up call presenting that attacker-chosen id was accepted, while a "+
			"different, never-initialized id was rejected - proving the server does enforce "+
			"sessions but trusts an identifier the client dictated. Per the Streamable HTTP "+
			"transport the server must mint the session id itself and reject unrecognized "+
			"ids (HTTP 404). An attacker can fix a known id, lure a victim onto it, and ride "+
			"the victim's authenticated session (CWE-384).", endpoint)
	if crossPrincipal != "" {
		desc += fmt.Sprintf(" A second principal (%q) successfully presented the same "+
			"pre-seeded id, confirming the fixed session is borrowable across principals.", crossPrincipal)
	}
	evidence := fmt.Sprintf(
		"endpoint: %s\nclient-supplied Mcp-Session-Id: accepted (value omitted)\npre-seeded id accepted: yes\n"+
			"un-initialized random id accepted: no (rejected)", endpoint)
	if crossPrincipal != "" {
		evidence += fmt.Sprintf("\ncross-principal borrow (%s): accepted", crossPrincipal)
	}
	return attack.Finding{
		RuleID:      e.rule.ID,
		RuleName:    e.rule.Name,
		Severity:    "high",
		Confidence:  attack.ConfirmedExploit,
		Title:       "MCP server adopts a client-supplied Mcp-Session-Id (session fixation)",
		Description: desc,
		Evidence:    evidence,
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
		Chain:       chain,
	}
}

// crossPrincipalFor returns the first configured principal whose token differs
// from the default identity, to demonstrate a cross-principal session borrow.
func crossPrincipalFor(opts attack.Options) (attack.Principal, bool) {
	for _, p := range opts.Principals {
		if p.Token != opts.Token {
			return p, true
		}
	}
	return attack.Principal{}, false
}
