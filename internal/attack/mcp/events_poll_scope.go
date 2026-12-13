package mcp

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/calbebop/batesian/internal/attack"
)

const (
	eventsPollPageCap = 4
	eventsPollItemCap = 32
	eventsPollBatch   = 16
	eventsPollLimit   = 1 << 20
)

type EventsPollScopeExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("mcp-events-poll-scope", func(rc attack.RuleContext) attack.Executor {
		return &EventsPollScopeExecutor{rule: rc}
	})
}

func NewEventsPollScopeExecutor(rc attack.RuleContext) *EventsPollScopeExecutor {
	return &EventsPollScopeExecutor{rule: rc}
}

func (e *EventsPollScopeExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	probe := opts.MCPEventsPollProbe
	if probe == nil {
		return nil, fmt.Errorf("%w: configure mcp_events_poll_probe with a disposable event and trigger", attack.ErrInconclusive)
	}
	if probe.EventName == "" || probe.TriggerTool == "" || probe.EventArguments == nil ||
		probe.TriggerArguments == nil || len(probe.PrivateMarker) < 16 ||
		containsEventMarker(probe.EventArguments, probe.PrivateMarker) ||
		!containsEventMarker(probe.TriggerArguments, probe.PrivateMarker) {
		return nil, fmt.Errorf("%w: the Events poll probe needs an exact event, trigger, arguments, and private marker", attack.ErrInconclusive)
	}
	owner, caller, err := subscriptionPrincipals(opts.Principals, &attack.MCPSubscriptionProbe{
		Owner: probe.Owner, Caller: probe.Caller,
	})
	if err != nil {
		return nil, err
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewUnauthHTTPClient(opts, vars)
	var session mcpSession
	for _, endpoint := range modernDiscoveryEndpoints(vars.BaseURL, "") {
		candidate := mcpSession{Endpoint: endpoint, Era: EraModern}
		result, raw, callErr := eventsPrincipalCall(ctx, client, candidate, owner, 1, "server/discover", nil, nil)
		if callErr == nil && result != nil && modernWireAdvertised(raw) && eventsAdvertised(raw) {
			session = candidate
			break
		}
	}
	if session.Endpoint == "" {
		return nil, fmt.Errorf("%w: the owner did not discover a modern MCP endpoint advertising Events", attack.ErrInconclusive)
	}
	_, callerRaw, err := eventsPrincipalCall(ctx, client, session, caller, 2, "server/discover", nil, nil)
	if err != nil || !modernWireAdvertised(callerRaw) || !eventsAdvertised(callerRaw) {
		return nil, fmt.Errorf("%w: the caller did not discover the same modern Events endpoint", attack.ErrInconclusive)
	}
	ownerSchema, err := listedPollEvent(ctx, client, session, owner, probe.EventName)
	if err != nil {
		return nil, err
	}
	callerSchema, err := listedPollEvent(ctx, client, session, caller, probe.EventName)
	if err != nil {
		return nil, err
	}
	ownerCursor, err := bootstrapEventPoll(ctx, client, session, owner, ownerSchema, probe, 100)
	if err != nil {
		return nil, err
	}
	callerCursor, err := bootstrapEventPoll(ctx, client, session, caller, callerSchema, probe, 101)
	if err != nil {
		return nil, err
	}
	schema, err := subscriptionToolSchema(ctx, client, session, owner, probe.TriggerTool)
	if err != nil {
		return nil, err
	}
	if !subscriptionTrigger(ctx, client, session, owner, schema, &attack.MCPSubscriptionProbe{
		TriggerTool: probe.TriggerTool, TriggerArguments: probe.TriggerArguments,
	}) {
		return nil, fmt.Errorf("%w: the approved event trigger did not complete", attack.ErrInconclusive)
	}
	window := 2 * attack.HTTPTimeout(opts)
	if window > 20*time.Second {
		window = 20 * time.Second
	}
	pollCtx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	ownerSeen, err := drainEventPoll(pollCtx, client, session, owner, ownerSchema, probe, ownerCursor, 110)
	if err != nil || !ownerSeen {
		return nil, fmt.Errorf("%w: the owner did not receive the seeded event with the exact marker", attack.ErrInconclusive)
	}
	callerSeen, err := drainEventPoll(pollCtx, client, session, caller, callerSchema, probe, callerCursor, 120)
	if err != nil {
		return nil, err
	}
	if !callerSeen {
		return nil, fmt.Errorf("%w: the caller poll did not return the seeded private event", attack.ErrInconclusive)
	}
	return []attack.Finding{{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "medium", Confidence: attack.RiskIndicator,
		Title:       "MCP Events poll delivered an owner event to another principal",
		Description: fmt.Sprintf("%s received a private event seeded by %s. Confirm whether these principals should share the event stream.", caller.name, owner.name),
		Evidence:    fmt.Sprintf("wire: MCP %s\nowner: %s\ncaller: %s\nboth principals: Events advertised and poll delivery listed\nboth cursors: established before trigger\nowner and caller: event name and exact private marker matched\nevent data, marker, cursors, and tool arguments omitted", modernEraVersion, owner.name, caller.name),
		Remediation: e.rule.Remediation, TargetURL: session.Endpoint,
	}}, nil
}

func eventsAdvertised(raw []byte) bool {
	settings, ok := extensionObject(raw)[eventsExtension]
	return ok && eventSettingsIssue(settings) == ""
}

func eventsPrincipalCall(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, id int, method string, params map[string]interface{}, schema map[string]interface{}) (map[string]interface{}, []byte, error) {
	headers, body := session.request(id, method, params)
	attachPrincipal(headers, principal)
	meta := body["params"].(map[string]interface{})["_meta"].(map[string]interface{})
	meta[metaClientCapabilities] = map[string]interface{}{
		"extensions": map[string]interface{}{eventsExtension: map[string]interface{}{}},
	}
	if method == "events/poll" {
		args, _ := params["arguments"].(map[string]interface{})
		paramHeaders, err := toolParamHeaders(schema, args)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: event argument headers are invalid", attack.ErrInconclusive)
		}
		for name, value := range paramHeaders {
			headers[name] = value
		}
	}
	resp, err := client.POSTLimited(ctx, session.Endpoint, headers, body, eventsPollLimit)
	if err != nil || resp == nil {
		return nil, nil, fmt.Errorf("%w: %s did not answer", attack.ErrInconclusive, method)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, nil, fmt.Errorf("%w: %s was denied", attack.ErrInconclusive, method)
	}
	verdict, envelope := classifyProbe(resp, nil, id)
	if verdict != probeAnswered || !validRPCResult(envelope) {
		return nil, nil, fmt.Errorf("%w: %s did not return a valid result", attack.ErrInconclusive, method)
	}
	result, ok := envelope["result"].(map[string]interface{})
	if !ok || result["resultType"] != "complete" {
		return nil, nil, fmt.Errorf("%w: %s did not complete", attack.ErrInconclusive, method)
	}
	return result, resp.Body, nil
}

func listedPollEvent(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, name string) (map[string]interface{}, error) {
	seen := map[string]bool{}
	var params map[string]interface{}
	itemsChecked := 0
	for page := 0; page < eventsPollPageCap; page++ {
		result, _, err := eventsPrincipalCall(ctx, client, session, principal, 10+page, "events/list", params, nil)
		if err != nil {
			return nil, err
		}
		items, ok := result["events"].([]interface{})
		if !ok {
			break
		}
		for _, raw := range items {
			if itemsChecked == eventsPollItemCap {
				break
			}
			itemsChecked++
			entry, ok := raw.(map[string]interface{})
			if !ok || entry["name"] != name || eventDescriptorIssue(entry) != "" {
				continue
			}
			for _, mode := range entry["delivery"].([]interface{}) {
				if mode == "poll" {
					schema, ok := entry["inputSchema"].(map[string]interface{})
					if ok {
						return schema, nil
					}
					break
				}
			}
		}
		cursor, present := result["nextCursor"].(string)
		if !present || cursor == "" || seen[cursor] || itemsChecked == eventsPollItemCap {
			break
		}
		seen[cursor] = true
		params = map[string]interface{}{"cursor": cursor}
	}
	return nil, fmt.Errorf("%w: both principals must list the exact event with poll delivery within the entry cap", attack.ErrInconclusive)
}

func bootstrapEventPoll(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, schema map[string]interface{}, probe *attack.MCPEventsPollProbe, id int) (string, error) {
	result, _, err := eventsPrincipalCall(ctx, client, session, principal, id, "events/poll",
		map[string]interface{}{"name": probe.EventName, "arguments": probe.EventArguments, "cursor": nil, "maxEvents": eventsPollBatch}, schema)
	if err != nil {
		return "", err
	}
	cursor, ok := result["cursor"].(string)
	events, eventsOK := result["events"].([]interface{})
	truncated, truncOK := result["truncated"].(bool)
	hasMore, moreOK := result["hasMore"].(bool)
	if !ok || cursor == "" || !eventsOK || len(events) != 0 || !truncOK || truncated || !moreOK || hasMore {
		return "", fmt.Errorf("%w: initial events/poll did not establish a clean replay cursor", attack.ErrInconclusive)
	}
	return cursor, nil
}

func drainEventPoll(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, schema map[string]interface{}, probe *attack.MCPEventsPollProbe, cursor string, id int) (bool, error) {
	seen := map[string]bool{cursor: true}
	itemsChecked := 0
	for page := 0; page < eventsPollPageCap; page++ {
		result, _, err := eventsPrincipalCall(ctx, client, session, principal, id+page, "events/poll",
			map[string]interface{}{"name": probe.EventName, "arguments": probe.EventArguments, "cursor": cursor, "maxEvents": eventsPollBatch}, schema)
		if err != nil {
			return false, err
		}
		events, ok := result["events"].([]interface{})
		truncated, truncOK := result["truncated"].(bool)
		hasMore, moreOK := result["hasMore"].(bool)
		next, cursorOK := result["cursor"].(string)
		if !ok || !truncOK || truncated || !moreOK || !cursorOK || next == "" || len(events) > eventsPollBatch || itemsChecked+len(events) > eventsPollItemCap {
			return false, fmt.Errorf("%w: events/poll returned an incomplete or invalid batch", attack.ErrInconclusive)
		}
		for _, raw := range events {
			item, ok := raw.(map[string]interface{})
			eventID, hasID := item["eventId"].(string)
			timestamp, hasTime := item["timestamp"].(string)
			_, timeErr := time.Parse(time.RFC3339Nano, timestamp)
			if ok && hasID && eventID != "" && hasTime && timeErr == nil &&
				item["name"] == probe.EventName && containsEventMarker(item["data"], probe.PrivateMarker) {
				return true, nil
			}
		}
		itemsChecked += len(events)
		if next == cursor && hasMore || seen[next] && next != cursor {
			return false, fmt.Errorf("%w: events/poll repeated a backlog cursor", attack.ErrInconclusive)
		}
		seen[next] = true
		cursor = next
		if !hasMore {
			break
		}
	}
	return false, nil
}

func containsEventMarker(value interface{}, marker string) bool {
	switch v := value.(type) {
	case string:
		return v == marker
	case map[string]interface{}:
		for _, item := range v {
			if containsEventMarker(item, marker) {
				return true
			}
		}
	case []interface{}:
		for _, item := range v {
			if containsEventMarker(item, marker) {
				return true
			}
		}
	}
	return false
}
