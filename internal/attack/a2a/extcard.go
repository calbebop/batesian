// Package a2a contains attack executors for the A2A protocol.
package a2a

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	protocola2a "github.com/calbebop/batesian/internal/protocol/a2a"
)

const extCardHTTPPath = "/extendedAgentCard"

// ExtCardExecutor checks whether an extended A2A card is disclosed without a
// valid credential over JSON-RPC or HTTP GET.
type ExtCardExecutor struct {
	rule attack.RuleContext
}

type extCardAccess struct {
	resp   *attack.Response
	usable bool
	denied bool
}

// NewExtCardExecutor creates an executor for the extcard-unauth-disclosure attack type.
func init() {
	attack.Register("extcard-unauth-disclosure", func(rc attack.RuleContext) attack.Executor { return NewExtCardExecutor(rc) })
}

func NewExtCardExecutor(r attack.RuleContext) *ExtCardExecutor {
	return &ExtCardExecutor{rule: r}
}

func (e *ExtCardExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	ctx = withTenantRouting(ctx)
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// All probes test whether the endpoint is accessible without (or with an invalid)
	// token, so we always use an unauthClient. The fabricated-token probes inject the
	// bad token explicitly via the per-request header map rather than via opts.Token.
	unauthClient := attack.NewUnauthHTTPClient(opts, vars)

	invalidToken := "batesian-invalid-" + vars.RandID
	var best *attack.Finding
	bestRank := 0
	var incomplete []string
	incompleteErr := func() error {
		if len(incomplete) == 0 {
			return nil
		}
		return fmt.Errorf("%w: extended card reads were not judged: %s", attack.ErrInconclusive,
			strings.Join(incomplete, "; "))
	}
	recordPair := func(transport, target string, invalid, anonymous extCardAccess) bool {
		target = attack.RedactURL(target)
		var finding attack.Finding
		rank := 0
		switch {
		case invalid.usable && anonymous.denied:
			finding, rank = e.finding(transport, target, invalidToken, invalid.resp), 3
		case anonymous.usable:
			finding, rank = e.finding(transport, target, "", anonymous.resp), 2
		case invalid.usable:
			finding, rank = e.unjudgedFinding(transport, target, invalid.resp), 1
			incomplete = append(incomplete, transport+" "+target+": anonymous control did not return an Agent Card or authentication refusal")
		}
		if rank > bestRank {
			best, bestRank = &finding, rank
		}
		return rank == 3
	}

	reached := false
	jsonrpcEP, endpointOK := resolveA2AEndpoint(ctx, unauthClient, vars.BaseURL)
	for _, ep := range []string{jsonrpcEP, endpoint.AppendPath(vars.BaseURL, "/v1/message:send")} {
		for _, version := range []string{"1.0", "0.3.0"} {
			var pair [2]extCardAccess
			for i, token := range []string{invalidToken, ""} {
				resp, usable, reason := e.probeJSONRPC(ctx, unauthClient, ep, token, vars.RandID, version)
				pair[i] = extCardAccess{resp: resp, usable: usable, denied: extCardJSONRPCDenied(resp, "batesian-"+vars.RandID)}
				if reason != "" {
					credential := "anonymous"
					if token != "" {
						credential = "invalid token"
					}
					incomplete = append(incomplete, fmt.Sprintf("JSON-RPC %s %s: %s", version, credential, reason))
				}
				if resp != nil && resp.StatusCode != 404 {
					reached = true
				}
			}
			if recordPair("JSON-RPC", ep, pair[0], pair[1]) {
				return []attack.Finding{*best}, incompleteErr()
			}
		}
	}

	restInterfaces := resolveHTTPJSONInterfaces(ctx, unauthClient, vars.BaseURL)
	if len(restInterfaces) == 0 {
		restInterfaces = []httpJSONInterface{{base: vars.BaseURL}}
	}
	for _, iface := range restInterfaces {
		base := iface.base
		ctx := withHTTPJSONInterface(ctx, iface)
		for _, route := range []struct{ path, version string }{
			{extCardHTTPPath, "1.0"},
			{"/v1/card", "0.3.0"},
		} {
			extURL := endpoint.AppendPath(base, route.path)
			var pair [2]extCardAccess
			for i, token := range []string{invalidToken, ""} {
				headers := restVersionHeaders(route.version, nil)
				if token != "" {
					headers["Authorization"] = "Bearer " + token
				}
				resp, err := unauthClient.GET(ctx, extURL, headers)
				if err != nil || resp == nil {
					incomplete = append(incomplete, route.path+": no response")
					continue
				}
				pair[i] = extCardAccess{
					resp: resp, usable: extCardDisclosed(resp),
					denied: resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden,
				}
				if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
					resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode >= 300 && resp.StatusCode < 400 {
					incomplete = append(incomplete, fmt.Sprintf("%s: HTTP %d", route.path, resp.StatusCode))
					continue
				}
				if resp.StatusCode != 404 {
					reached = true
				}
			}
			if recordPair("HTTP GET", extURL, pair[0], pair[1]) {
				return []attack.Finding{*best}, incompleteErr()
			}
		}
	}

	if best != nil {
		return []attack.Finding{*best}, incompleteErr()
	}
	if err := incompleteErr(); err != nil {
		return nil, err
	}
	if !reached {
		return nil, attack.ErrInconclusive
	}
	return nil, notTestableGiven(ctx, unauthClient, vars.BaseURL, endpointOK)
}

func extCardJSONRPCDenied(resp *attack.Response, requestID string) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return true
	}
	_, _, hasError, valid := discoveryResponse(resp.Body, requestID)
	return valid && hasError && errMessageIsAuth(resp.Body)
}

func (e *ExtCardExecutor) unjudgedFinding(transport, endpoint string, resp *attack.Response) attack.Finding {
	return attack.Finding{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "medium", Confidence: attack.RiskIndicator,
		Title: "Extended Agent Card returned to a fabricated token without a usable anonymous control",
		Description: "The endpoint returned an extended Agent Card to a fabricated bearer token. " +
			"The anonymous request did not establish whether the card is public or the token bypassed authentication.",
		Evidence: fmt.Sprintf("transport: %s\nHTTP %d from %s\nAuthorization: fabricated Bearer token\nanonymous control: inconclusive\ncard content omitted",
			transport, resp.StatusCode, endpoint),
		Remediation: e.rule.Remediation, TargetURL: endpoint,
	}
}

// finding builds an extended-card disclosure finding. A non-empty token means a
// fabricated invalid bearer token was accepted (critical auth bypass); an empty
// token means the card was returned with no credentials (high disclosure).
func (e *ExtCardExecutor) finding(transport, endpoint, token string, resp *attack.Response) attack.Finding {
	if token != "" {
		return attack.Finding{
			RuleID:     e.rule.ID,
			RuleName:   e.rule.Name,
			Severity:   "critical",
			Confidence: attack.ConfirmedExploit,
			Title:      fmt.Sprintf("Extended Agent Card (%s) returned to a fabricated Bearer token", transport),
			Description: fmt.Sprintf(
				"%s %s returned HTTP %d for the extended agent card while presenting an invalid "+
					"token. The server claims authentication but does not validate it, so any "+
					"caller can read the privileged extended card.", transport, endpoint, resp.StatusCode),
			Evidence:    fmt.Sprintf("transport: %s\nHTTP %d from %s\nAuthorization: fabricated Bearer token\ncard content omitted", transport, resp.StatusCode, endpoint),
			Remediation: e.rule.Remediation,
			TargetURL:   endpoint,
		}
	}
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      fmt.Sprintf("Extended Agent Card (%s) accessible without authentication", transport),
		Description: fmt.Sprintf(
			"%s %s returned HTTP %d for the extended agent card without any Authorization header. "+
				"The card may expose skills or interfaces beyond the public Agent Card.",
			transport, endpoint, resp.StatusCode),
		Evidence:    fmt.Sprintf("transport: %s\nHTTP %d from %s (no auth)\ncard content omitted", transport, resp.StatusCode, endpoint),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
}

// probeJSONRPC accepts only a matching reply containing a complete Agent Card.
func (e *ExtCardExecutor) probeJSONRPC(ctx context.Context, client *attack.HTTPClient, endpoint, token, randID, version string) (*attack.Response, bool, string) {
	requestID := "batesian-" + randID
	headers := restVersionHeaders(version, nil)
	method := "GetExtendedAgentCard"
	if version != "1.0" {
		method = "agent/getAuthenticatedExtendedCard"
	}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	resp, err := client.POST(ctx, endpoint, headers, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  method,
		"params":  map[string]interface{}{},
	})
	if err != nil || resp == nil {
		return nil, false, "no response"
	}
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp, false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if !resp.IsSuccess() {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			return resp, false, ""
		}
		_, _, hasError, valid := discoveryResponse(resp.Body, requestID)
		if valid && hasError {
			return resp, false, ""
		}
		return resp, false, fmt.Sprintf("HTTP %d without a correlated refusal", resp.StatusCode)
	}
	result, _, hasError, valid := discoveryResponse(resp.Body, requestID)
	if !valid {
		return resp, false, "invalid JSON-RPC response"
	}
	return resp, !hasError && protocola2a.IsCompleteAgentCard(result), ""
}

// isJSONRPCError returns true if the body contains a JSON-RPC error object.
func isJSONRPCError(body []byte) bool {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return false
	}
	_, hasError := m["error"]
	return hasError
}

// extCardDisclosed accepts a successful HTTP response with a complete card.
func extCardDisclosed(resp *attack.Response) bool {
	return resp != nil && resp.IsSuccess() && protocola2a.IsCompleteAgentCard(resp.Body)
}
