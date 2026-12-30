package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"

	"github.com/calbebop/batesian/internal/attack"
)

// credentialPatterns detects secrets and credentials in resource content.
var credentialPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)AKIA[0-9A-Z]{16}`),                              // AWS access key
	regexp.MustCompile(`(?i)sk-[a-zA-Z0-9]{32,}`),                           // OpenAI API key
	regexp.MustCompile(`(?i)(api[_-]?key|api[_-]?secret)\s*[=:]\s*\S{10,}`), // Generic API key
	regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[=:]\s*\S{6,}`),         // Password
	regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),   // Private keys
	regexp.MustCompile(`(?i)ghp_[a-zA-Z0-9]{36}`),                           // GitHub token
	// Accept quoted values and the Authorization: Bearer header form.
	regexp.MustCompile(`(?i)(bearer|authorization)\s*[=:]\s*[\\"']*\s*(bearer\s+)?\S{10,}`), // Bearer/auth token
	regexp.MustCompile(`(?i)eyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}`),                     // JWT
	// Require @ to distinguish URI userinfo from an ordinary host:port.
	regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s:@]+@[^/\s]+`), // URI userinfo credentials
}

// maxResourceReads bounds the scan and is reported in finding evidence.
const maxResourceReads = 5

// ResourcesUnauthExecutor probes MCP resources/list and resources/read without
// authentication (rule mcp-resources-unauth-001).
type ResourcesUnauthExecutor struct {
	rule attack.RuleContext
}

// NewResourcesUnauthExecutor creates an executor for the mcp-resources-unauth attack type.
func init() {
	attack.Register("mcp-resources-unauth", func(rc attack.RuleContext) attack.Executor { return NewResourcesUnauthExecutor(rc) })
}

func NewResourcesUnauthExecutor(r attack.RuleContext) *ResourcesUnauthExecutor {
	return &ResourcesUnauthExecutor{rule: r}
}

func (e *ResourcesUnauthExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// This probe must remain anonymous even when the scan has a token.
	client := attack.NewUnauthHTTPClient(opts, vars)

	// The two protocol wires can enforce different policies.
	return runOnEachWireWithDirect(ctx, client, vars.BaseURL, "resources/list", "resources", func(session mcpSession) ([]attack.Finding, bool) {
		return e.probeSession(ctx, client, session)
	})
}

// The list response sets the verdict; later reads only refine the finding.
func (e *ResourcesUnauthExecutor) probeSession(ctx context.Context, client *attack.HTTPClient, session mcpSession) (findings []attack.Finding, determined bool) {
	budget := defaultListInventoryBudget()
	return e.probeSessionBudget(ctx, client, session, &budget)
}

func (e *ResourcesUnauthExecutor) probeSessionBudget(ctx context.Context, client *attack.HTTPClient,
	session mcpSession, budget *listInventoryBudget) (findings []attack.Finding, determined bool) {
	// Step 1: resources/list - enumerate available resources
	listResp, err := boundedListPost(ctx, client, session, 3, "resources/list", nil, nil, budget)
	verdict, listBody := classifyProbe(listResp, err, 3)
	if verdict != probeAnswered {
		return nil, listResp != nil && err == nil &&
			(listResp.StatusCode == http.StatusUnauthorized || listResp.StatusCode == http.StatusForbidden)
	}
	if !budget.addBody(len(listResp.Body)) {
		return nil, false
	}

	if errObj, ok := listBody["error"].(map[string]interface{}); ok {
		code := rpcErrorCode(errObj["code"])
		message, _ := errObj["message"].(string)
		return nil, authFlavoredError(code, message) ||
			(code == -32601 && !session.ServerSupports("resources"))
	}
	if _, hasErr := listBody["error"]; hasErr {
		return nil, false
	}

	result, ok := listBody["result"].(map[string]interface{})
	if !ok {
		return nil, false
	}
	if resultType, present := result["resultType"]; present && resultType != "complete" {
		return nil, false
	}
	resourcesRaw, ok := result["resources"].([]interface{})
	if !ok {
		return nil, false
	}
	taken := budget.takeItems(len(resourcesRaw))
	capped := taken < len(resourcesRaw)
	resourcesRaw = resourcesRaw[:taken]

	cursor, more, validCursor := resourcesListCursor(result)
	complete := validCursor && !more && !capped
	seen := map[string]bool{}
	nextID := 4
	for p := 1; p < 10 && more && !capped; p++ {
		if seen[cursor] {
			break
		}
		seen[cursor] = true
		pageID := nextID
		nextID++
		pageResp, pageErr := boundedListPost(ctx, client, session, pageID, "resources/list",
			map[string]interface{}{"cursor": cursor}, nil, budget)
		pageVerdict, pageBody := classifyProbe(pageResp, pageErr, pageID)
		if pageVerdict != probeAnswered {
			break
		}
		if !budget.addBody(len(pageResp.Body)) {
			break
		}
		if _, hasErr := pageBody["error"]; hasErr {
			break
		}
		pageResult, ok := pageBody["result"].(map[string]interface{})
		if !ok {
			break
		}
		if resultType, present := pageResult["resultType"]; present && resultType != "complete" {
			break
		}
		pageResources, ok := pageResult["resources"].([]interface{})
		if !ok {
			break
		}
		taken = budget.takeItems(len(pageResources))
		resourcesRaw = append(resourcesRaw, pageResources[:taken]...)
		if taken < len(pageResources) {
			break
		}
		cursor, more, validCursor = resourcesListCursor(pageResult)
		if !validCursor {
			break
		}
		if !more {
			complete = true
			break
		}
	}

	if len(resourcesRaw) == 0 {
		return nil, complete
	}

	// Keep the URIs for read requests, not for report evidence.
	var uris []string
	invalidEntries := false
	for _, r := range resourcesRaw {
		if rm, ok := r.(map[string]interface{}); ok {
			if uri, ok := rm["uri"].(string); ok && uri != "" {
				uris = append(uris, uri)
				continue
			}
		}
		invalidEntries = true
	}
	if len(uris) == 0 {
		return nil, false
	}
	evidence := fmt.Sprintf("HTTP %d from %s\nresources listed: %d (URIs omitted)", listResp.StatusCode, session.Endpoint, len(uris))
	if !complete {
		evidence += "\nlisting incomplete: stopped before the final page"
	}
	if invalidEntries {
		evidence += "\nlisting incomplete: malformed resource entries were omitted"
	}

	findings = append(findings, attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "info",
		Confidence: attack.RiskIndicator,
		Title:      fmt.Sprintf("MCP resources/list accessible without authentication (%d resources)", len(uris)),
		Description: fmt.Sprintf(
			"resources/list at %s returned %d resource URIs without authentication. This may be "+
				"intentional; the listing alone does not establish a protection boundary or sensitive content.",
			session.Endpoint, len(uris)),
		Evidence:    evidence,
		Remediation: e.rule.Remediation,
		TargetURL:   session.Endpoint,
	})

	// Check later resources before settling on a benign read.
	read, examined, outcomes := e.readResources(ctx, client, session, uris, nextID)
	findings[0].Evidence += "\nresources/read attempts:"
	for i, outcome := range outcomes {
		findings[0].Evidence += fmt.Sprintf("\n  %d: %s", i+1, outcome)
	}
	if read == nil {
		findings[0].Evidence += "\nresource content access not confirmed"
		return findings, complete && !invalidEntries
	}

	// A readable public resource may be intentional. A credential pattern raises
	// concern, but pattern matching alone cannot prove the credential is live.
	sev := "info"
	if read.credEvidence != "" {
		sev = "high"
	}

	evidenceLines := fmt.Sprintf("HTTP %d from %s\nlisted resource: %d of %d (URI omitted)\nresources examined: %d of %d listed\ncontent: %d bytes returned (omitted)",
		read.statusCode, session.Endpoint, read.ordinal, len(uris), examined, len(uris), read.contentLength)
	title := "MCP resource read returned content without authentication"
	description := fmt.Sprintf("resources/read for listed resource %d at %s returned content without authentication. "+
		"This may be intentional if the resource is public; review its intended audience.", read.ordinal, session.Endpoint)

	if read.credEvidence != "" {
		title = "MCP resource read returned potential credentials without authentication"
		description += "\n\nCredential pattern detected in content: " + read.credEvidence
		evidenceLines += "\n" + read.credEvidence
	}

	findings = append(findings, attack.Finding{
		RuleID:      e.rule.ID,
		RuleName:    e.rule.Name,
		Severity:    sev,
		Confidence:  attack.RiskIndicator,
		Title:       title,
		Description: description,
		Evidence:    evidenceLines,
		Remediation: e.rule.Remediation,
		TargetURL:   session.Endpoint,
	})

	return findings, complete && !invalidEntries
}

// resourceRead is one successfully read resource.
type resourceRead struct {
	ordinal       int
	statusCode    int
	contentLength int
	credEvidence  string
}

// readResources reads resources until one yields a credential, up to
// maxResourceReads. It returns that resource if any content matched, otherwise
// the first resource that could be read at all, along with the number of
// resources it attempted. A nil result means nothing could be read.
//
// examined is reported in the finding's evidence, because a run that stopped at
// the cap has not looked at everything and must not read as though it had.
func (e *ResourcesUnauthExecutor) readResources(ctx context.Context, client *attack.HTTPClient, session mcpSession, uris []string, firstID int) (result *resourceRead, examined int, outcomes []string) {
	var first *resourceRead

	for i, uri := range uris {
		if examined >= maxResourceReads {
			break
		}
		examined++

		read, outcome := e.readResource(ctx, client, session, uri, firstID+i)
		outcomes = append(outcomes, outcome)
		if read == nil {
			continue
		}
		read.ordinal = i + 1
		// A credential is the strongest evidence available, so stop as soon as
		// one turns up rather than spending the remaining budget.
		if read.credEvidence != "" {
			return read, examined, outcomes
		}
		if first == nil {
			first = read
		}
	}

	return first, examined, outcomes
}

// readResource returns the observed outcome even when no content is available.
func (e *ResourcesUnauthExecutor) readResource(ctx context.Context, client *attack.HTTPClient, session mcpSession, uri string, id int) (*resourceRead, string) {
	// Distinct ids per read: reusing one id across requests makes a server's
	// replies ambiguous to correlate.
	resp, err := session.post(ctx, client, id, "resources/read", map[string]interface{}{"uri": uri})
	if err != nil || resp == nil {
		return nil, "incomplete (transport error)"
	}
	if !resp.IsSuccess() {
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return nil, fmt.Sprintf("denied (HTTP %d)", resp.StatusCode)
		}
		return nil, fmt.Sprintf("incomplete (HTTP %d)", resp.StatusCode)
	}

	var body struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  *struct {
			ResultType string `json:"resultType"`
			Contents   *[]struct {
				URI  string  `json:"uri"`
				Text *string `json:"text"`
				Blob *string `json:"blob"`
			} `json:"contents"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(resp.Body, &body) != nil || body.JSONRPC != "2.0" ||
		string(body.ID) != strconv.Itoa(id) {
		return nil, "incomplete (invalid JSON-RPC response)"
	}
	if len(body.Error) != 0 {
		return nil, "incomplete (JSON-RPC error)"
	}
	if body.Result == nil {
		return nil, "incomplete (missing result)"
	}
	if body.Result.ResultType == "input_required" {
		return nil, "incomplete (input required)"
	}
	if body.Result.ResultType != "" && body.Result.ResultType != "complete" {
		return nil, "incomplete (unexpected result type)"
	}
	if body.Result.Contents == nil {
		return nil, "incomplete (missing resource contents)"
	}
	read := &resourceRead{statusCode: resp.StatusCode}
	invalidContent := false
	for _, item := range *body.Result.Contents {
		if item.URI == "" {
			invalidContent = true
			continue
		}
		var payload []byte
		if item.Text != nil && *item.Text != "" {
			payload = []byte(*item.Text)
		} else if item.Blob != nil {
			decoded, err := base64.StdEncoding.DecodeString(*item.Blob)
			if err != nil {
				invalidContent = true
				continue
			}
			if len(decoded) == 0 {
				continue
			}
			payload = decoded
		} else {
			continue
		}
		read.contentLength += len(payload)
		for _, re := range credentialPatterns {
			if loc := re.FindIndex(payload); loc != nil {
				read.credEvidence = fmt.Sprintf("Pattern matched: %s at byte offset %d", re.String(), loc[0])
				return read, "content returned"
			}
		}
	}
	if read.contentLength == 0 {
		if invalidContent {
			return nil, "incomplete (invalid resource content)"
		}
		return nil, "no non-empty content returned"
	}
	return read, "content returned"
}

func resourcesListCursor(result map[string]interface{}) (string, bool, bool) {
	next, present := result["nextCursor"]
	if !present || next == nil {
		return "", false, true
	}
	cursor, ok := next.(string)
	if !ok {
		return "", false, false
	}
	return cursor, true, true
}

// initializeMCP performs the MCP initialize handshake and returns a session
// containing the working endpoint and the Mcp-Session-Id header value (if any).
// Servers implementing MCP 2025-03-26 require the session ID on all follow-up
// requests; omitting it causes 4xx errors that silently suppress findings.
func initializeMCP(ctx context.Context, client *attack.HTTPClient, baseURL string) (mcpSession, error) {
	// A sibling rule may already have resolved which path completes a
	// handshake. Try it first and skip the remaining candidates; if that one
	// endpoint stops answering mid-scan (restart, flake), fall through to the
	// full walk rather than trusting a stale resolution.
	endpoints := endpointCandidates(baseURL)
	cachedEp, hadCached := client.Discovery().LegacyEndpoint(baseURL)
	if hadCached {
		endpoints = append([]string{cachedEp}, endpoints...)
	}
	// Why the walk failed, so a rule that could not run can say what happened
	// instead of sending the operator to check their network. Classified from the
	// responses this loop already has, so it costs no extra requests.
	var observed initObservation
	for _, ep := range endpoints {
		initResp, err := client.POST(ctx, ep, nil, legacyHandshakeBody())
		if err != nil {
			if hadCached && ep == cachedEp {
				client.Discovery().ForgetLegacy(baseURL, cachedEp)
			}
			continue // transport failure: nothing answered, so nothing to explain
		}
		if !initResp.IsSuccess() || !initializeSucceeded(initResp.Body) {
			closeProbeSession(ctx, client, ep, initResp, "", latestStable)
			if hadCached && ep == cachedEp {
				client.Discovery().ForgetLegacy(baseURL, cachedEp)
			}
			observed.observe(classifyInitFailure(ep, client.PresentsCredential(ep), initResp))
			continue
		}

		session := mcpSession{
			Endpoint:        ep,
			Era:             EraLegacy,
			SessionID:       initResp.Headers.Get("Mcp-Session-Id"),
			ProtocolVersion: negotiatedVersion(initResp.Body),
			RawInit:         initResp.Body,
		}

		ack, ackErr := client.POST(ctx, ep, session.header(), map[string]interface{}{
			"jsonrpc": "2.0",
			"method":  "notifications/initialized",
		})
		if !initializedNotificationOK(ack, ackErr) {
			closeLegacySessions(ctx, client, []mcpSession{session})
			if hadCached && ep == cachedEp {
				client.Discovery().ForgetLegacy(baseURL, cachedEp)
			}
			return mcpSession{}, fmt.Errorf("%w: notifications/initialized at %s did not complete",
				attack.ErrInconclusive, ep)
		}

		client.Discovery().RememberLegacy(baseURL, ep)

		return session, nil
	}

	// No candidate path completed a legacy handshake. Before reporting the target
	// as unreachable, check whether it is actually a modern (2026-07-28) server,
	// which has no initialize method at all.
	if err := modernEraReason(ctx, client, endpoints); err != nil {
		return mcpSession{}, err
	}

	// Something answered and explained itself. Era detection still gets first say,
	// because "your server speaks a revision we do not" is a better answer than the
	// refusal that revision produced.
	if observed.rank > rankNothing {
		return mcpSession{}, handshakeRefusal{observed.reason}
	}

	return mcpSession{}, fmt.Errorf("no MCP server found at %s", baseURL)
}

// modernEraReason returns the error to carry forward when none of endpoints
// completed a legacy handshake but one of them turns out to speak the modern
// (2026-07-28) revision, and nil when none does.
//
// Distinguishing the two is the difference between telling an operator "this
// scanner does not speak your protocol version" and a bare "could not connect".
// It runs only on a failure path, so a legacy server, still the norm, pays
// nothing for it.
func modernEraReason(ctx context.Context, client *attack.HTTPClient, endpoints []string) error {
	for _, ep := range endpoints {
		if detectEra(ctx, client, ep) == EraModern {
			return fmt.Errorf("%w: %s speaks MCP %s (stateless era), which these rules do not yet support",
				errModernEra, ep, modernEraVersion)
		}
	}
	return nil
}
