package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// ScopeConfusionExecutor checks whether tools/call enforces credential scopes.
// Mutating tools run only when named in Options.MCPScopeTools.
type ScopeConfusionExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-scope-confusion", func(rc attack.RuleContext) attack.Executor { return NewScopeConfusionExecutor(rc) })
}

func NewScopeConfusionExecutor(r attack.RuleContext) *ScopeConfusionExecutor {
	return &ScopeConfusionExecutor{rule: r}
}

const scopeCandidateCap = 6
const scopePageCap = 10
const scopeCanaryPrefix = "batesian-nonexistent-"

const (
	scopeIDListFull     = 3
	scopeIDListLim      = 4
	scopeIDAnon         = 5
	scopeIDListPageBase = 100
	scopeIDFullBase     = 10
	scopeIDLimBase      = 20
)

func (e *ScopeConfusionExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewUnauthHTTPClient(opts, vars)

	// Check credentials only after confirming a tool surface.
	princA, princB, credErr := scopePrincipals(opts)
	discovery := princA
	if credErr != nil {
		discovery = taskPrincipal{name: "the configured credential", token: opts.Token}
	}

	sessions, sessErr := openSessionsAs(ctx, client, vars.BaseURL, discovery)
	defer closeLegacySessionsWith(ctx, client, sessions, func(h map[string]string) { attachPrincipal(h, discovery) })
	if sessErr != nil && len(sessions) == 0 {
		return nil, sessErr
	}

	var findings []attack.Finding
	capabilityKnown := false
	var incomplete []string
	if sessErr != nil {
		incomplete = append(incomplete, "wire discovery: "+sessErr.Error())
	}

	for _, sessA := range sessions {
		if !sessA.ServerSupports("tools") {
			continue // this wire has no tool surface; nothing for the rule to say
		}
		capabilityKnown = true

		if credErr != nil {
			return nil, credErr
		}

		fs, reason, determined := e.probeSession(ctx, client, sessA, princA, princB, vars.RandID, opts.MCPScopeTools)
		findings = append(findings, labelEra(sessA, fs)...)
		if !determined {
			if reason == "" {
				reason = "probe returned no verdict"
			}
			incomplete = append(incomplete, fmt.Sprintf("%s wire at %s: %s", sessA.Era, sessA.Endpoint, reason))
		}
	}

	if !capabilityKnown {
		if len(incomplete) > 0 {
			return nil, fmt.Errorf("%w: %s; no served wire advertises the tools capability at %s",
				attack.ErrInconclusive, strings.Join(incomplete, "; "), vars.BaseURL)
		}
		return nil, fmt.Errorf("%w: no served wire advertises the tools capability at %s",
			attack.ErrInconclusive, vars.BaseURL)
	}
	if len(incomplete) > 0 {
		reason := strings.Join(incomplete, "; ")
		return findings, fmt.Errorf("%w: %s", attack.ErrInconclusive, reason)
	}
	return findings, nil
}

func scopePrincipals(opts attack.Options) (a, b taskPrincipal, err error) {
	if len(opts.Principals) < 2 {
		return a, b, fmt.Errorf("%w: telling whether tool access honours granted scopes needs two "+
			"differently-scoped credentials, and %d principal(s) were configured; pass a full and a "+
			"limited identity as two --principal flags (or a config with two principals)",
			attack.ErrInconclusive, len(opts.Principals))
	}
	a, err = configuredTaskPrincipal(opts.Principals[0])
	if err != nil {
		return a, b, err
	}
	b, err = configuredTaskPrincipal(opts.Principals[1])
	if err != nil {
		return a, b, err
	}
	if len(principalIdentityHeaders(a)) == 0 || len(principalIdentityHeaders(b)) == 0 {
		return a, b, fmt.Errorf("%w: principals %q and %q each need a credential or identity header",
			attack.ErrInconclusive, a.name, b.name)
	}
	if samePrincipalIdentity(a, b) {
		return a, b, fmt.Errorf("%w: principals %q and %q present the same credential, so there is "+
			"no scope boundary between them for this rule to test",
			attack.ErrInconclusive, a.name, b.name)
	}
	return a, b, nil
}

func openSessionsAs(ctx context.Context, client *attack.HTTPClient, baseURL string, p taskPrincipal) ([]mcpSession, error) {
	legacy, legacyErr := scopeHandshake(ctx, client, baseURL, p)
	var out []mcpSession
	var modernErr error
	endpoints := endpointCandidates(baseURL)
	if legacyErr == nil {
		legacy.Era = EraLegacy
		out = append(out, legacy)
		endpoints = modernDiscoveryEndpoints(baseURL, legacy.Endpoint)
	}

	for _, ep := range endpoints {
		modern, ok, err := scopeDiscoverModern(ctx, client, ep, p)
		modernErr = errors.Join(modernErr, err)
		if ok {
			out = append(out, modern)
			break
		}
	}
	if len(out) == 0 {
		if errors.Is(legacyErr, attack.ErrInconclusive) {
			return nil, errors.Join(legacyErr, modernErr)
		}
		return nil, errors.Join(inconclusive(legacyErr), modernErr)
	}
	if errors.Is(legacyErr, attack.ErrInconclusive) {
		return out, errors.Join(legacyErr, modernErr)
	}
	return out, modernErr
}

type scopeNotificationFailure struct{ reason string }

func (f scopeNotificationFailure) Error() string { return f.reason }
func (f scopeNotificationFailure) Unwrap() error { return attack.ErrInconclusive }

func scopeDiscoverModern(ctx context.Context, client *attack.HTTPClient, endpoint string, p taskPrincipal) (mcpSession, bool, error) {
	const requestID = "batesian-scope-discover"
	probe := mcpSession{Endpoint: endpoint, Era: EraModern}
	resp, err := probe.postShaping(ctx, client, requestID, "server/discover", nil,
		func(h map[string]string) { attachPrincipal(h, p) })
	if err != nil || resp == nil {
		return mcpSession{}, false, fmt.Errorf("%w: modern wire discovery for %q at %s did not answer",
			attack.ErrInconclusive, p.name, endpoint)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= http.StatusInternalServerError {
		return mcpSession{}, false, fmt.Errorf("%w: modern wire discovery for %q at %s returned HTTP %d",
			attack.ErrInconclusive, p.name, endpoint, resp.StatusCode)
	}
	body, parsed := parseResponseBody(resp.Body)
	if resp.IsSuccess() && parsed && uncorrelatedRPCReply(body, requestID) {
		return mcpSession{}, false, fmt.Errorf("%w: modern wire discovery for %q at %s returned an unmatched response",
			attack.ErrInconclusive, p.name, endpoint)
	}
	if !resp.IsAccepted() || !modernWireAdvertised(resp.Body) {
		return mcpSession{}, false, nil
	}
	if !parsed || !matchesRPCStringID(body, requestID) || !validRPCResult(body) {
		return mcpSession{}, false, fmt.Errorf("%w: modern wire discovery for %q at %s returned an unmatched response",
			attack.ErrInconclusive, p.name, endpoint)
	}
	return mcpSession{
		Endpoint:        endpoint,
		Era:             EraModern,
		ProtocolVersion: modernEraVersion,
		RawInit:         resp.Body,
	}, true, nil
}

func scopeHandshake(ctx context.Context, client *attack.HTTPClient, baseURL string, p taskPrincipal) (mcpSession, error) {
	return scopeHandshakeCandidates(ctx, client, baseURL, endpointCandidates(baseURL), p)
}

func scopeHandshakeAt(ctx context.Context, client *attack.HTTPClient, endpoint string, p taskPrincipal) (mcpSession, error) {
	return scopeHandshakeCandidates(ctx, client, endpoint, []string{endpoint}, p)
}

func scopeHandshakeCandidates(ctx context.Context, client *attack.HTTPClient, baseURL string, endpoints []string, p taskPrincipal) (mcpSession, error) {
	var observed initObservation
	for _, ep := range endpoints {
		headers := map[string]string{}
		attachPrincipal(headers, p)
		resp, err := client.POST(ctx, ep, headers, map[string]interface{}{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]interface{}{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]interface{}{},
				"clientInfo":      map[string]interface{}{"name": "batesian", "version": attack.Version},
			},
		})
		if err != nil {
			closeScopeResponseSession(ctx, client, ep, resp, p)
			continue
		}
		if !resp.IsSuccess() || !initializeSucceeded(resp.Body) {
			closeScopeResponseSession(ctx, client, ep, resp, p)
			observed.observe(classifyInitFailure(ep, len(principalIdentityHeaders(p)) != 0, resp))
			continue
		}
		if !scopeResponseMatches(resp.Body, 1) {
			closeScopeResponseSession(ctx, client, ep, resp, p)
			observed.observe(initObservation{rankRefused, fmt.Sprintf(
				"the MCP initialize response at %s did not match its request", ep)})
			continue
		}
		session := mcpSession{
			Endpoint:        ep,
			Era:             EraLegacy,
			SessionID:       resp.Headers.Get("Mcp-Session-Id"),
			ProtocolVersion: negotiatedVersion(resp.Body),
			RawInit:         resp.Body,
		}
		initializedHeaders := session.header()
		attachPrincipal(initializedHeaders, p)
		initialized, err := client.POST(ctx, ep, initializedHeaders, map[string]interface{}{
			"jsonrpc": "2.0", "method": "notifications/initialized",
		})
		if !initializedNotificationOK(initialized, err) {
			closeLegacySessionsWith(ctx, client, []mcpSession{session}, func(h map[string]string) { attachPrincipal(h, p) })
			return mcpSession{}, scopeNotificationFailure{fmt.Sprintf(
				"the MCP initialized notification at %s for principal %q did not complete", ep, p.name)}
		}
		return session, nil
	}
	if observed.rank > rankNothing {
		return mcpSession{}, handshakeRefusal{observed.reason}
	}
	return mcpSession{}, fmt.Errorf("no MCP server found at %s", baseURL)
}

func closeScopeResponseSession(ctx context.Context, client *attack.HTTPClient, endpoint string,
	resp *attack.Response, p taskPrincipal) {
	if resp == nil || resp.Headers.Get("Mcp-Session-Id") == "" {
		return
	}
	closeLegacySessionsWith(ctx, client, []mcpSession{{
		Endpoint: endpoint, Era: EraLegacy, SessionID: resp.Headers.Get("Mcp-Session-Id"),
		ProtocolVersion: negotiatedVersionOr(resp.Body, "2025-11-25"),
	}}, func(h map[string]string) { attachPrincipal(h, p) })
}

type scopeTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Annotations *struct {
		ReadOnlyHint    *bool `json:"readOnlyHint"`
		DestructiveHint *bool `json:"destructiveHint"`
	} `json:"annotations"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

var scopeWriteVocabulary = []string{
	"write", "create", "delete", "remove", "update", "set_", "send", "exec",
	"run", "invoke", "admin", "install", "deploy", "restart", "shutdown",
	"grant", "revoke", "cancel",
}

func scopeLooksPrivileged(t scopeTool) bool {
	if t.Annotations != nil {
		if t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
			return true
		}
		if t.Annotations.ReadOnlyHint != nil && !*t.Annotations.ReadOnlyHint {
			return true
		}
	}
	lower := strings.ToLower(t.Name)
	for _, frag := range scopeWriteVocabulary {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

func (e *ScopeConfusionExecutor) probeSession(ctx context.Context, client *attack.HTTPClient, sessA mcpSession,
	princA, princB taskPrincipal, randID string, allowedTools []string) (findings []attack.Finding, stopReason string, determined bool) {

	candidates, listReason, ok := e.scopeCandidates(ctx, client, sessA, princA)
	if !ok {
		return nil, listReason, false
	}
	if len(candidates) == 0 {
		return nil, "", true // listed, and nothing privileged-shaped to test
	}
	if missing := unapprovedScopeTools(candidates, allowedTools); len(missing) > 0 {
		return nil, fmt.Sprintf("active scope probes require approval and an expected denial for the limited principal: %s; pass --mcp-scope-tool for each exact name",
			strings.Join(missing, ", ")), false
	}
	sessB := sessA
	if sessA.Era == EraLegacy {
		var err error
		sessB, err = scopeHandshakeAt(ctx, client, sessA.Endpoint, princB)
		if err != nil {
			return nil, fmt.Sprintf("the limited principal %q could not open a session at %s (%v)",
				princB.name, sessA.Endpoint, err), false
		}
		sessB.Era = EraLegacy
		defer closeLegacySessionsWith(ctx, client, []mcpSession{sessB}, func(h map[string]string) { attachPrincipal(h, princB) })
	}

	// Confirm the limited credential works before grading its refusals.
	listResp, listErr := sessB.postShaping(ctx, client, scopeIDListLim, "tools/list", nil,
		func(h map[string]string) { attachPrincipal(h, princB) })
	if verdict, _ := classifyProbe(listResp, listErr, scopeIDListLim); verdict != probeAnswered {
		return nil, fmt.Sprintf("tools/list refused the limited principal %q (%s), so its privilege "+
			"level was never established", princB.name, scopeVerdictName(verdict)), false
	}
	if !scopeResponseMatches(listResp.Body, scopeIDListLim) {
		return nil, fmt.Sprintf("tools/list returned no correlated response for the limited principal %q", princB.name), false
	}
	if _, _, ok := scopeListedTools(listResp.Body); !ok {
		return nil, fmt.Sprintf("tools/list returned no successful listing for the limited principal %q", princB.name), false
	}

	var incomplete []string
	if listReason != "" {
		incomplete = append(incomplete, listReason)
	}
	for i, cand := range candidates {
		// Each tool needs its own anonymous control. One public tool says nothing
		// about another tool's authorization boundary.
		anonymousCall := e.callAs(ctx, client, sessA, anonymousPrincipal, scopeIDAnon+i, cand, randID)
		if anonymousCall.headerMismatch {
			incomplete = append(incomplete, fmt.Sprintf("tools/call for %q returned HeaderMismatch on the anonymous control", cand.Name))
			continue
		}
		if scopeShowsToolResponse(anonymousCall, randID) {
			continue
		}
		if !scopeShowsAuthRefusal(anonymousCall) {
			incomplete = append(incomplete, fmt.Sprintf("the anonymous control for %q at %s returned no authorization verdict", cand.Name, sessA.Endpoint))
			continue
		}

		fullCall := e.callAs(ctx, client, sessA, princA, scopeIDFullBase+i, cand, randID)
		if fullCall.headerMismatch {
			return findings, fmt.Sprintf("tools/call for %q returned HeaderMismatch for the full principal", cand.Name), false
		}
		if !fullCall.answered {
			incomplete = append(incomplete, fmt.Sprintf("tools/call returned no correlated response for the full principal %q", princA.name))
			continue
		}
		if !scopeShowsToolResponse(fullCall, randID) {
			incomplete = append(incomplete, fmt.Sprintf("tools/call for %q did not establish a tool-specific response for the full principal %q",
				cand.Name, princA.name))
			continue
		}

		limCall := e.callAs(ctx, client, sessB, princB, scopeIDLimBase+i, cand, randID)
		if limCall.headerMismatch {
			return findings, fmt.Sprintf("tools/call for %q returned HeaderMismatch for the limited principal", cand.Name), false
		}
		if !limCall.answered {
			incomplete = append(incomplete, fmt.Sprintf("tools/call returned no correlated response for the limited principal %q", princB.name))
			continue
		}
		switch {
		case scopeShowsToolResponse(limCall, randID):
			confirmed := scopeShowsToolRan(fullCall, limCall, randID)
			findings = append(findings, e.finding(sessA.Endpoint, cand, princA.name, princB.name, confirmed, fullCall.succeeded() && limCall.succeeded()))
		case scopeShowsAuthRefusal(limCall):
			// Scope enforcement held.
		default:
			incomplete = append(incomplete, fmt.Sprintf("tools/call for %q returned no scope verdict for the limited principal %q",
				cand.Name, princB.name))
		}
	}
	if len(incomplete) > 0 {
		return findings, strings.Join(incomplete, "; "), false
	}
	return findings, "", true
}

func unapprovedScopeTools(candidates []scopeTool, allowed []string) []string {
	allow := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		allow[name] = true
	}
	var missing []string
	for _, candidate := range candidates {
		if !allow[candidate.Name] {
			missing = append(missing, candidate.Name)
		}
	}
	return missing
}

// scopeCandidates lists the privileged-looking tools, up to scopeCandidateCap. When
// ok is true, a non-empty reason means some of the tool list was left untested.
func (e *ScopeConfusionExecutor) scopeCandidates(ctx context.Context, client *attack.HTTPClient, sessA mcpSession, princA taskPrincipal) (cands []scopeTool, reason string, ok bool) {
	var params map[string]interface{}
	seen := map[string]bool{}
	// A listing failure after the cap is reached still leaves a full set to test.
	fail := func(reason string) ([]scopeTool, string, bool) {
		if len(cands) == scopeCandidateCap {
			return cands, "the rest of the tool list could not be read: " + reason, true
		}
		return nil, reason, false
	}
	for page := 0; page < scopePageCap; page++ {
		id := scopeIDListFull
		if page > 0 {
			id = scopeIDListPageBase + page
		}
		resp, err := sessA.postShaping(ctx, client, id, "tools/list", params,
			func(h map[string]string) { attachPrincipal(h, princA) })
		verdict, _ := classifyProbe(resp, err, id)
		if verdict != probeAnswered {
			return fail(fmt.Sprintf("tools/list refused the full principal %q (%s), so the privileged "+
				"surface could not be discovered", princA.name, scopeVerdictName(verdict)))
		}
		if !scopeResponseMatches(resp.Body, id) {
			return fail("tools/list returned no correlated response for the full principal")
		}
		tools, cursor, ok := scopeListedTools(resp.Body)
		if !ok {
			return fail("tools/list returned no parseable listing")
		}
		for _, t := range tools {
			if sessA.Era == EraModern {
				if _, err := toolParamHeaders(t.InputSchema, nil); err != nil {
					continue
				}
			}
			if scopeLooksPrivileged(t) {
				if len(cands) == scopeCandidateCap {
					return cands, fmt.Sprintf("only the first %d privileged-looking tools were tested", scopeCandidateCap), true
				}
				cands = append(cands, t)
			}
		}
		if cursor == nil {
			return cands, "", true
		}
		if seen[*cursor] {
			return fail("tools/list repeated a pagination cursor")
		}
		seen[*cursor] = true
		params = map[string]interface{}{"cursor": *cursor}
	}
	return fail("tools/list pagination exceeded the page limit")
}

func scopeListedTools(raw []byte) ([]scopeTool, *string, bool) {
	var body struct {
		Result struct {
			Tools      []scopeTool `json:"tools"`
			NextCursor *string     `json:"nextCursor"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &body) != nil || len(body.Error) != 0 || body.Result.Tools == nil {
		return nil, nil, false
	}
	return body.Result.Tools, body.Result.NextCursor, true
}

type scopeCallOutcome struct {
	text           string
	structured     bool
	structuredOnly bool
	protocolError  bool
	toolError      bool
	answered       bool
	headerMismatch bool
}

func (c scopeCallOutcome) succeeded() bool {
	return c.answered && !c.protocolError && !c.toolError
}

func scopeResponseMatches(body []byte, id int) bool {
	var response struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
	}
	if json.Unmarshal(body, &response) != nil || response.JSONRPC != "2.0" {
		return false
	}
	return string(response.ID) == strconv.Itoa(id)
}

// callAs invokes an approved tool and returns its response shape and text.
func (e *ScopeConfusionExecutor) callAs(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal, id int, cand scopeTool, randID string) scopeCallOutcome {
	args := scopeProbeArgs(cand.InputSchema, randID)
	params := map[string]interface{}{"name": cand.Name, "arguments": args}
	resp, err := s.postToolShaping(ctx, client, id, params, cand.InputSchema,
		func(h map[string]string) { attachPrincipal(h, p) })
	if isMCPHeaderMismatch(resp) {
		return scopeCallOutcome{headerMismatch: true}
	}
	if err != nil || !resp.IsSuccess() {
		// Preserve HTTP authorization failures for the classifier.
		if err == nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return scopeCallOutcome{text: fmt.Sprintf("http %d %s", resp.StatusCode, resp.Headers.Get("WWW-Authenticate")), answered: true}
		}
		return scopeCallOutcome{}
	}
	if !scopeResponseMatches(resp.Body, id) {
		return scopeCallOutcome{}
	}
	var body struct {
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			Content           []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(resp.Body, &body) != nil {
		return scopeCallOutcome{}
	}
	if body.Error.Message != "" {
		return scopeCallOutcome{text: body.Error.Message, protocolError: true, answered: true}
	}
	var sb strings.Builder
	for _, c := range body.Result.Content {
		sb.WriteString(c.Text)
		sb.WriteString("\n")
	}
	text := sb.String()
	// The anonymous control must establish its verdict from text alone.
	raw := body.Result.StructuredContent
	structured := len(principalIdentityHeaders(p)) > 0 && len(raw) > 0 && strings.TrimSpace(string(raw)) != "null"
	if structured && strings.TrimSpace(text) != "" {
		// Some servers repeat the text in a single-field structured wrapper.
		var wrapper map[string]interface{}
		if json.Unmarshal(raw, &wrapper) == nil && len(wrapper) == 1 {
			for _, value := range wrapper {
				if repeated, ok := value.(string); ok && repeated == strings.TrimSuffix(text, "\n") {
					structured = false
				}
			}
		}
	}
	structuredOnly := structured && strings.TrimSpace(text) == ""
	if structuredOnly {
		text = string(raw)
	}
	return scopeCallOutcome{text: text, structured: structured, structuredOnly: structuredOnly, toolError: body.Result.IsError, answered: true}
}

// scopeProbeArgs fills required fields with canary values.
func scopeProbeArgs(schema map[string]interface{}, randID string) map[string]interface{} {
	args := map[string]interface{}{}
	props, _ := schema["properties"].(map[string]interface{})
	required := map[string]bool{}
	req, _ := schema["required"].([]interface{})
	for _, r := range req {
		if s, ok := r.(string); ok {
			required[s] = true
		}
	}
	for name, raw := range props {
		if !required[name] {
			continue
		}
		spec, _ := raw.(map[string]interface{})
		switch spec["type"] {
		case "string":
			args[name] = scopeCanaryPrefix + randID
		case "number", "integer":
			args[name] = 1
		case "boolean":
			args[name] = false
		case "array":
			args[name] = []interface{}{}
		case "object":
			args[name] = map[string]interface{}{}
		}
	}
	if len(args) == 0 {
		args["batesian_probe"] = scopeCanaryPrefix + randID
	}
	return args
}

var scopeAuthFlavored = regexp.MustCompile(`(?i)(insufficient[_ ]?scope|missing[_ ]?scope|invalid[_ ]?token|` +
	`unauthorized|forbidden|access denied|not authorized|not permitted|permission denied|requires?[_ ](a )?scope|` +
	`scope[s]? required|insufficient.?privilege|not allowed)`)
var scopeExplicitScopeRefusal = regexp.MustCompile(`(?i)(insufficient[_ ]?scope|missing[_ ]?scope|scope[s]? required)`)

// scopeShowsAuthRefusal detects transport, protocol, and explicit scope refusals.
func scopeShowsAuthRefusal(call scopeCallOutcome) bool {
	// Text copied from structured content cannot establish a refusal on its own.
	if call.structuredOnly {
		return false
	}
	text := call.text
	if strings.HasPrefix(text, "http 401") || strings.HasPrefix(text, "http 403") {
		return true
	}
	return call.protocolError && text != "" && scopeAuthFlavored.MatchString(text) ||
		call.toolError && scopeExplicitScopeRefusal.MatchString(text)
}

// Error responses must echo the canary to distinguish them from generic refusals.
func scopeShowsToolResponse(call scopeCallOutcome, randID string) bool {
	text := call.text
	if text == "" {
		return false
	}
	if strings.HasPrefix(text, "http ") {
		return false // a status-line reading is always a refusal shape here
	}
	if scopeAuthFlavored.MatchString(text) {
		return false // refused, not dispatched
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "unknown tool") || strings.Contains(lower, "no such tool") ||
		strings.Contains(lower, "method not found") ||
		(strings.Contains(lower, "tool ") && strings.Contains(lower, "not found")) {
		return false
	}
	if call.protocolError || call.toolError {
		return strings.Contains(text, scopeCanaryPrefix+randID)
	}
	return strings.TrimSpace(text) != ""
}

// Matching text and a repeated probe alone can also describe a refusal or no-op.
// Confirm only a whole completion statement naming the probe. Keep other
// tool-specific responses as indicators rather than guessing from free text.
func scopeShowsToolRan(full, limited scopeCallOutcome, randID string) bool {
	if !full.succeeded() || !limited.succeeded() || full.text != limited.text {
		return false
	}
	if full.structured || limited.structured {
		return false
	}
	probe := regexp.QuoteMeta(scopeCanaryPrefix + randID)
	// Enumerate paired delimiters and nouns so qualifiers cannot masquerade as
	// an object type. Every alternative must consume the entire trimmed text.
	quotedProbe := "(?:" + probe + "|'" + probe + "'|\"" + probe + "\"|`" + probe + "`)"
	noun := "(?:item|file|folder|record|entry|user|account|document|message|email|task|resource)"
	target := "(?:(?:the )?" + noun + " )?" + quotedProbe
	verb := "(?:created|deleted|updated|removed|sent|executed)"
	completion := regexp.MustCompile("(?i)^(?:(?:successfully )?" + verb + " " + target +
		"|" + target + " " + verb + "(?: successfully)?" +
		"|" + target + " (?:has been|was) " + verb +
		"|email sent to " + quotedProbe + ")[.!]?$")
	return completion.MatchString(strings.TrimSpace(limited.text))
}

func scopeVerdictName(v probeVerdict) string {
	switch v {
	case probeRejected:
		return "refused"
	default:
		return "no verdict"
	}
}

func (e *ScopeConfusionExecutor) finding(endpoint string, cand scopeTool, fullName, limName string, confirmed, succeeded bool) attack.Finding {
	finding := attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "medium",
		Confidence: attack.RiskIndicator,
		Title:      fmt.Sprintf("MCP tools/call exposes %q to a scope-limited credential", cand.Name),
		Description: fmt.Sprintf(
			"The same approved tools/call for %q at %s was sent as two principals: %q "+
				"(full) and %q (limited). Both received a tool-specific response, while an "+
				"unauthenticated call to that tool was refused. An error response can reflect "+
				"validation before execution; review the tool's scope enforcement.",
			cand.Name, endpoint, fullName, limName),
		Evidence: fmt.Sprintf(
			"endpoint: %s\ntool: %s\nfull principal %q: tool-specific response\n"+
				"limited principal %q: tool-specific response (expected denial supplied by operator)\n"+
				"anonymous control for this tool: refused",
			endpoint, cand.Name, fullName, limName),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
	switch {
	case confirmed:
		finding.Severity = "high"
		finding.Confidence = attack.ConfirmedExploit
		finding.Title = fmt.Sprintf("MCP tools/call runs %q under a scope-limited credential", cand.Name)
		finding.Description = fmt.Sprintf(
			"The same approved tools/call for %q at %s returned the same successful result for %q (full) "+
				"and %q (limited), stating completion for the probe value, while an unauthenticated call was refused. The configured "+
				"limited credential reached a tool it should not be authorized to use.",
			cand.Name, endpoint, fullName, limName)
		finding.Evidence += "\nfull and limited tool results: successful, identical completion statements naming the probe value"
	case succeeded:
		finding.Description = fmt.Sprintf(
			"The same approved tools/call for %q at %s returned successful results for %q (full) "+
				"and %q (limited), while an unauthenticated call was refused. The results don't show "+
				"that the tool ran for the limited credential: the text could be a refusal or a no-op. "+
				"Check what the tool did for that credential.",
			cand.Name, endpoint, fullName, limName)
		finding.Evidence += "\nfull and limited tool results: successful, but they don't show that the tool ran"
	}
	return finding
}
