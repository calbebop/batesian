package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/calbebop/batesian/internal/attack"
)

// probeVerdict records whether a probe received a usable answer.
type probeVerdict int

const (
	// probeInconclusive means no protocol-level verdict was established.
	probeInconclusive probeVerdict = iota
	// probeRejected means an auth status or matching JSON-RPC error was returned.
	probeRejected
	// probeAnswered means a matching JSON-RPC response arrived over HTTP 2xx.
	probeAnswered
)

// classifyProbe requires the response ID to match, except for HTTP 401/403.
func classifyProbe(resp *attack.Response, err error, expectedID int) (probeVerdict, map[string]interface{}) {
	if err != nil || resp == nil {
		return probeInconclusive, nil
	}

	body, parsed := parseResponseBody(resp.Body)
	if parsed {
		parsed = matchesRPCID(body, expectedID)
	}

	if resp.IsSuccess() {
		if !parsed || (!validRPCResult(body) && !validRPCError(body)) {
			return probeInconclusive, nil
		}
		return probeAnswered, body
	}

	// An auth status is an answer on its own, whatever the body looks like.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return probeRejected, nil
	}
	if parsed && validRPCError(body) {
		return probeRejected, nil
	}
	return probeInconclusive, nil
}

func parseResponseBody(raw []byte) (map[string]interface{}, bool) {
	var body map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&body) != nil || body == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return body, true
}

func matchesRPCID(body map[string]interface{}, expectedID int) bool {
	id, ok := body["id"].(json.Number)
	return ok && id.String() == strconv.Itoa(expectedID)
}

func matchesRPCStringID(body map[string]interface{}, expectedID string) bool {
	id, ok := body["id"].(string)
	return ok && id == expectedID
}

func uncorrelatedRPCReply(body map[string]interface{}, expectedID string) bool {
	return (validRPCResult(body) || validRPCError(body)) && !matchesRPCStringID(body, expectedID)
}

func validRPCResult(body map[string]interface{}) bool {
	if body["jsonrpc"] != "2.0" {
		return false
	}
	if _, hasID := body["id"]; !hasID {
		return false
	}
	if _, hasError := body["error"]; hasError {
		return false
	}
	_, hasResult := body["result"]
	return hasResult
}

func validRPCError(body map[string]interface{}) bool {
	if body["jsonrpc"] != "2.0" {
		return false
	}
	if _, hasID := body["id"]; !hasID {
		return false
	}
	if _, hasResult := body["result"]; hasResult {
		return false
	}
	errObj, ok := body["error"].(map[string]interface{})
	if !ok {
		return false
	}
	code, ok := errObj["code"].(json.Number)
	if !ok {
		return false
	}
	if _, err := strconv.ParseInt(code.String(), 10, 64); err != nil {
		return false
	}
	_, ok = errObj["message"].(string)
	return ok
}

// authFlavoredError requires an explicit refusal. SDKs also use -32001 for
// missing sessions and -32002 for missing resources.
func authFlavoredError(_ int, msg string) bool {
	return attack.AuthFlavoredMessage(msg)
}

// dispatchSignal classifies how an unauthenticated probe response proves the
// handler was reached past the auth layer.
type dispatchSignal int

const (
	// dispatchNone means the response does not prove the handler was reached.
	dispatchNone dispatchSignal = iota
	// dispatchResult means the response carried a JSON-RPC result envelope.
	dispatchResult
	// dispatchError is a non-auth JSON-RPC error; it may come from middleware.
	dispatchError
)

// classifyDispatch inspects an unauthenticated probe response body (already
// known to be HTTP 2xx, since the caller returns early on a non-2xx auth gate).
// It returns the envelope type and, for dispatchError, the JSON-RPC error code.
func classifyDispatch(body map[string]interface{}) (dispatchSignal, int) {
	if errObj, ok := body["error"].(map[string]interface{}); ok {
		msg, _ := errObj["message"].(string)
		code := rpcErrorCode(errObj["code"])
		if code == -32601 {
			return dispatchNone, 0 // method not found despite the advertised capability
		}
		if authFlavoredError(code, msg) {
			return dispatchNone, 0 // auth enforced via a JSON-RPC error
		}
		if code == -32001 || (code == -32002 && msg == "") {
			return dispatchNone, 0 // ambiguous SDK code without dispatch evidence
		}
		return dispatchError, code
	}
	if _, ok := body["result"]; ok {
		return dispatchResult, 0
	}
	return dispatchNone, 0
}

func rpcErrorCode(value interface{}) int {
	switch code := value.(type) {
	case json.Number:
		parsed, _ := strconv.Atoi(code.String())
		return parsed
	case float64:
		return int(code)
	default:
		return 0
	}
}

// accessVerdict records an unauthenticated probe's outcome.
type accessVerdict int

const (
	// accessUndetermined means authorization could not be assessed.
	accessUndetermined accessVerdict = iota
	// accessGranted means a matching JSON-RPC result was returned.
	accessGranted
	// accessRefused means an auth status or matching JSON-RPC error was returned.
	accessRefused
	// accessUnknownError means the no-session control returned an unrecognized error.
	accessUnknownError
)

// classifyAccess requires a matching response ID, except for HTTP 401/403.
func classifyAccess(resp *attack.Response, err error, expectedID int) accessVerdict {
	if err != nil || resp == nil {
		return accessUndetermined
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return accessRefused
	}
	body, ok := parseResponseBody(resp.Body)
	if !ok || !matchesRPCID(body, expectedID) {
		return accessUndetermined
	}
	if resp.IsSuccess() && validRPCResult(body) {
		return accessGranted
	}
	if validRPCError(body) {
		return accessRefused
	}
	return accessUndetermined
}

// classifyAuthAccess only treats an authorization rejection as a closed gate.
// Other JSON-RPC errors do not establish a downgrade boundary.
func classifyAuthAccess(resp *attack.Response, err error, expectedID int) accessVerdict {
	if err != nil || resp == nil {
		return accessUndetermined
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return accessRefused
	}
	body, ok := parseResponseBody(resp.Body)
	if !ok || !matchesRPCID(body, expectedID) {
		return accessUndetermined
	}
	if resp.IsSuccess() && validRPCResult(body) {
		return accessGranted
	}
	if resp.IsSuccess() && validRPCError(body) {
		if attack.AuthFlavoredMessage(jsonRPCErrorMessage(resp.Body)) {
			return accessRefused
		}
	}
	return accessUndetermined
}

// hasToolListing reports whether a tools/list result carries a tools array. A
// null or empty result answers the request without listing anything.
func hasToolListing(body map[string]interface{}) bool {
	result, _ := body["result"].(map[string]interface{})
	_, ok := result["tools"].([]interface{})
	return ok
}

// sameToolListing compares names in memory. It never returns server content.
func sameToolListing(baseline, stripped map[string]interface{}) bool {
	names := func(body map[string]interface{}) (map[string]int, bool) {
		result, _ := body["result"].(map[string]interface{})
		tools, ok := result["tools"].([]interface{})
		if !ok {
			return nil, false
		}
		counts := make(map[string]int, len(tools))
		for _, item := range tools {
			tool, _ := item.(map[string]interface{})
			name, ok := tool["name"].(string)
			if !ok || name == "" {
				return nil, false
			}
			counts[name]++
		}
		return counts, true
	}
	// Compare only the returned page. Cursor values may differ between sessions.
	page := func(body map[string]interface{}) (bool, bool) {
		result, _ := body["result"].(map[string]interface{})
		if result["nextCursor"] == nil {
			return false, true
		}
		cursor, ok := result["nextCursor"].(string)
		return cursor != "", ok
	}
	wantMore, wantPageOK := page(baseline)
	gotMore, gotPageOK := page(stripped)
	if !wantPageOK || !gotPageOK || wantMore != gotMore {
		return false
	}
	want, wantOK := names(baseline)
	got, gotOK := names(stripped)
	if !wantOK || !gotOK || len(want) != len(got) || wantMore && len(want) == 0 {
		return false
	}
	for name, count := range want {
		if got[name] != count {
			return false
		}
	}
	return true
}

// requireToolListing downgrades a granted tools/list verdict to undetermined
// when the result has no tools array.
func requireToolListing(verdict accessVerdict, resp *attack.Response) accessVerdict {
	if verdict != accessGranted {
		return verdict
	}
	if body, ok := parseResponseBody(resp.Body); !ok || !hasToolListing(body) {
		return accessUndetermined
	}
	return accessGranted
}

// incompleteSessionFinding preserves an observation without claiming that an
// unfinished comparison proved session-based access.
func incompleteSessionFinding(rule attack.RuleContext, endpoint, observation, reason string) attack.Finding {
	return attack.Finding{
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		Severity:    "medium",
		Confidence:  attack.RiskIndicator,
		Title:       "MCP session comparison incomplete",
		Description: observation + ". " + reason + ". Manually verify session handling before treating this as an exploit.",
		Evidence:    fmt.Sprintf("endpoint: %s\n%s\n%s", endpoint, observation, reason),
		Remediation: rule.Remediation,
		TargetURL:   endpoint,
	}
}
