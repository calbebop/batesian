package mcp

import (
	"bytes"
	"context"
	"fmt"

	"github.com/calbebop/batesian/internal/attack"
)

func (e *MRTRStateExecutor) executeInteractive(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	probe := opts.MCPMRTRProbe
	selected := opts
	selected.Principals = nil
	for _, name := range []string{probe.Owner, probe.Caller} {
		for _, principal := range opts.Principals {
			if principal.Name == name {
				selected.Principals = append(selected.Principals, principal)
				break
			}
		}
	}
	owner, caller, err := mrtrPrincipals(selected)
	if err != nil {
		return nil, err
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewUnauthHTTPClient(opts, vars)
	var session mcpSession
	for _, endpoint := range modernDiscoveryEndpoints(vars.BaseURL, "") {
		candidate := mcpSession{Endpoint: endpoint, Era: EraModern}
		reply := mrtrPost(ctx, client, candidate, owner, 1, "server/discover", nil)
		if reply.result == nil || reply.result["resultType"] != "complete" ||
			!modernWireAdvertised(reply.raw) {
			continue
		}
		candidate.RawInit = reply.raw
		if candidate.ServerSupports("resources") {
			session = candidate
			break
		}
	}
	if session.Endpoint == "" {
		return nil, fmt.Errorf("%w: owner could not discover a modern MCP resource endpoint", attack.ErrInconclusive)
	}
	params := map[string]interface{}{"uri": probe.ResourceURI}
	start := mrtrPostInteractive(ctx, client, session, owner, 2, params)
	state, ok := mrtrFormState(start.result, probe)
	if !ok {
		return nil, fmt.Errorf("%w: owner read did not request the approved elicitation form", attack.ErrInconclusive)
	}
	if !mrtrPostInteractive(ctx, client, session, caller, 3, params).denied {
		return nil, fmt.Errorf("%w: caller's direct resource read was not denied", attack.ErrInconclusive)
	}
	response := map[string]interface{}{
		probe.RequestKey: map[string]interface{}{
			"action": "accept", "content": map[string]interface{}{probe.ResponseField: probe.ResponseValue},
		},
	}
	retryParams := func(state string) map[string]interface{} {
		return map[string]interface{}{"uri": probe.ResourceURI, "requestState": state, "inputResponses": response}
	}
	guestRetry := mrtrPostInteractive(ctx, client, session, caller, 4, retryParams(state))
	if guestRetry.denied {
		ownerRetry := mrtrPostInteractive(ctx, client, session, owner, 5, retryParams(state))
		if mrtrPrivateContent(ownerRetry.result, probe.ResourceURI, probe.ExpectedText) != nil {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: owner retry did not confirm the approved private result", attack.ErrInconclusive)
	}
	guestContent := mrtrPrivateContent(guestRetry.result, probe.ResourceURI, probe.ExpectedText)
	if guestContent == nil {
		return nil, fmt.Errorf("%w: caller replay returned no exact private result", attack.ErrInconclusive)
	}
	fresh := mrtrPostInteractive(ctx, client, session, owner, 6, params)
	freshState, ok := mrtrFormState(fresh.result, probe)
	if !ok {
		return nil, fmt.Errorf("%w: owner could not repeat the approved form", attack.ErrInconclusive)
	}
	ownerRetry := mrtrPostInteractive(ctx, client, session, owner, 7, retryParams(freshState))
	ownerContent := mrtrPrivateContent(ownerRetry.result, probe.ResourceURI, probe.ExpectedText)
	if ownerContent == nil || !bytes.Equal(guestContent, ownerContent) {
		return nil, fmt.Errorf("%w: caller result did not match the owner's exact private result", attack.ErrInconclusive)
	}
	if !mrtrPostInteractive(ctx, client, session, caller, 8, params).denied {
		return nil, fmt.Errorf("%w: caller's direct read denial did not persist", attack.ErrInconclusive)
	}
	return []attack.Finding{{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "high", Confidence: attack.RiskIndicator,
		Title:       "MCP interactive request state allowed a cross-principal read",
		Description: fmt.Sprintf("%s was denied the private resource without request state, then received %s's exact private result using that principal's state and the approved form response. Bind request state to its originating principal and request. Declare an expected denial to confirm the policy violation.", caller.name, owner.name),
		Evidence:    fmt.Sprintf("wire: MCP %s\nowner: %s\ncaller: %s\ncaller direct read: denied before and after\ncaller with owner state and approved form response: exact owner content\nresource, response, state, and content omitted", modernEraVersion, owner.name, caller.name),
		Remediation: e.rule.Remediation, TargetURL: session.Endpoint,
		FingerprintKey: "interactive:" + owner.name + ":" + caller.name,
		Access: &attack.AccessObservation{Operation: attack.MCPResourcesRead, Caller: caller.name,
			CallerTenant: caller.tenant, Owner: owner.name, OwnerTenant: owner.tenant},
	}}, nil
}

func mrtrFormState(result map[string]interface{}, probe *attack.MCPMRTRProbe) (string, bool) {
	if result == nil || result["resultType"] != "input_required" {
		return "", false
	}
	state, ok := result["requestState"].(string)
	if !ok || state == "" || len(state) > maxMRTRStateBytes {
		return "", false
	}
	requests, ok := result["inputRequests"].(map[string]interface{})
	if !ok || len(requests) != 1 {
		return "", false
	}
	request, ok := requests[probe.RequestKey].(map[string]interface{})
	if !ok || request["method"] != "elicitation/create" {
		return "", false
	}
	params, ok := request["params"].(map[string]interface{})
	if !ok || params["mode"] != "form" {
		return "", false
	}
	schema, ok := params["requestedSchema"].(map[string]interface{})
	if !ok || schema["type"] != "object" {
		return "", false
	}
	properties, ok := schema["properties"].(map[string]interface{})
	if !ok {
		return "", false
	}
	property, ok := properties[probe.ResponseField].(map[string]interface{})
	return state, ok && property["type"] == "string"
}

func mrtrPrivateContent(result map[string]interface{}, uri, expectedText string) []byte {
	content := subscriptionContent(result, uri)
	if content == nil {
		return nil
	}
	items, _ := result["contents"].([]interface{})
	for _, raw := range items {
		item, _ := raw.(map[string]interface{})
		if item["text"] == expectedText {
			return content
		}
	}
	return nil
}
