package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/calbebop/batesian/internal/attack"
)

// TaskIDORExecutor checks whether 2025-11-25 durable tasks are scoped to their
// creating authorization context. It invokes only approved, annotated tools.
//
// The modern extension removes tasks/result and tasks/list and permits task IDs
// as bearer capabilities. A cross-principal read with a known ID alone does not
// prove IDOR there. This rule tests only the legacy wire.
type TaskIDORExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-task-idor", func(rc attack.RuleContext) attack.Executor { return NewTaskIDORExecutor(rc) })
}

func NewTaskIDORExecutor(r attack.RuleContext) *TaskIDORExecutor {
	return &TaskIDORExecutor{rule: r}
}

// taskPollBudget bounds how long the rule waits for a task to reach a terminal
// status. tasks/result blocks until terminal by spec, so the rule polls
// tasks/get instead and only calls tasks/result once the task has finished.
const (
	taskPollBudget   = 12 * time.Second
	taskPollInterval = 750 * time.Millisecond
	taskPollMaxTries = 16
)

// safeTool is an approved task-capable tool.
type safeTool struct {
	name string
	args map[string]interface{}
}

// authEvidence describes the authentication boundary proven by the control.
type authEvidence struct {
	enforcedOn string
	anonProbe  string
}

// taskPrincipal includes headers because gateways may use them to resolve tenants.
type taskPrincipal struct {
	name    string
	token   string
	tenant  string
	headers map[string]string
}

// anonymous is the no-credential principal used by the discriminator.
var anonymousPrincipal = taskPrincipal{name: "anonymous"}

// taskPrincipals requires two distinct credentials; session IDs are not
// authorization contexts. Headers participate in credential identity.
func taskPrincipals(opts attack.Options) (a, b taskPrincipal, err error) {
	if len(opts.Principals) < 2 {
		return a, b, fmt.Errorf("%w: this rule reads one authorization context's task as another "+
			"and %d principal(s) were configured; pass two --principal flags (or a config with two "+
			"principals) to run it", attack.ErrInconclusive, len(opts.Principals))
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
			"no second authorization context for this rule to cross",
			attack.ErrInconclusive, a.name, b.name)
	}
	return a, b, nil
}

// taskPremise distinguishes success, an explicit negative response, and no verdict.
type taskPremise int

const (
	// premiseMet: the precondition holds and the rule can continue.
	premiseMet taskPremise = iota
	// premiseAbsent: the server explicitly refused or lacks the requested feature.
	premiseAbsent
	// premiseUndetermined: the probe returned no protocol-level verdict. Not tested.
	premiseUndetermined
)

func (e *TaskIDORExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	seen := make(map[string]bool)
	forward, forwardErr := e.executeDirection(ctx, target, opts, seen)
	if ctx.Err() != nil {
		return forward, errors.Join(forwardErr, fmt.Errorf("%w: reverse task check was interrupted", attack.ErrInconclusive))
	}
	if _, _, err := taskPrincipals(opts); err != nil {
		return forward, forwardErr
	}
	reverseOpts := opts
	reverseOpts.Principals = append([]attack.Principal(nil), opts.Principals...)
	reverseOpts.Principals[0], reverseOpts.Principals[1] = reverseOpts.Principals[1], reverseOpts.Principals[0]
	reverse, reverseErr := e.executeDirection(ctx, target, reverseOpts, seen)
	for i := range forward {
		forward[i].Evidence += "\nowner: first configured principal; reader: second configured principal"
	}
	for _, finding := range reverse {
		matched := false
		for i := range forward {
			if forward[i].Title == finding.Title && forward[i].TargetURL == finding.TargetURL {
				forward[i].Evidence += "\nreverse direction: also observed"
				matched = true
				break
			}
		}
		if !matched {
			finding.Evidence += "\nowner: second configured principal; reader: first configured principal"
			forward = append(forward, finding)
		}
	}
	return forward, errors.Join(forwardErr, reverseErr)
}

func (e *TaskIDORExecutor) executeDirection(ctx context.Context, target string, opts attack.Options, seen map[string]bool) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// One transport, with credentials attached per request, so each session can
	// present a different principal.
	client := attack.NewUnauthHTTPClient(opts, vars)

	// The credential check comes AFTER the capability gates below, deliberately. A
	// server with no task surface is not applicable whatever credentials were passed,
	// and telling an operator to add two principals when adding them would change
	// nothing is worse than saying the feature is absent. So discovery runs as the best
	// credential available, which is principal A whenever principals were configured.
	princA, princB, credErr := taskPrincipals(opts)
	discovery := princA
	if credErr != nil {
		discovery = taskPrincipal{name: "the configured credential", token: opts.Token}
	}

	// Session A, which also discovers the endpoint.
	sessA, initErr := e.initSession(ctx, client, vars.BaseURL, discovery)
	defer closeTaskIDORSession(ctx, client, sessA, discovery)
	if initErr != nil {
		if errors.Is(initErr, attack.ErrInconclusive) {
			return nil, initErr
		}
		return nil, inconclusive(initErr) // not an MCP server, and why
	}

	// Gate on the tasks capability and on task-augmented tools/call specifically.
	if !sessA.ServerSupports("tasks") || !tasksSupportsToolCall(sessA.RawInit) {
		// An advertised extension or unknown revision may carry tasks outside the
		// core capability this rule checks. Neither establishes an absent surface.
		if tasksExtensionAdvertised(sessA.RawInit) {
			return nil, fmt.Errorf("%w: %s carries tasks under the %s extension rather than the "+
				"2025-11-25 core capability, and this rule drives the core wire only",
				attack.ErrInconclusive, sessA.Endpoint, tasksExtensionName)
		}
		if !knownHandshakeVersion(sessA.ProtocolVersion) {
			return nil, fmt.Errorf("%w: initialize reported unrecognized MCP version %s, so task capability semantics were not established",
				attack.ErrInconclusive, sessA.ProtocolVersion)
		}
		return nil, nil
	}

	// The task surface is present, so a missing second identity is now the reason the
	// rule cannot run rather than a detail about a server it does not apply to.
	if credErr != nil {
		return nil, credErr
	}

	// Gate on finding a tool this rule is willing to invoke.
	tool, toolPremise, pending := e.findSafeTaskTool(ctx, client, sessA, princA, vars.RandID, opts.MCPInvokeTools)
	if len(pending) > 0 {
		sort.Strings(pending)
		return nil, fmt.Errorf("%w: approve an exact task-capable tool name with --mcp-invoke-tool before task probes: %s",
			attack.ErrInconclusive, strings.Join(pending, ", "))
	}
	switch toolPremise {
	case premiseAbsent:
		return nil, nil // no tool declares itself safe to invoke: nothing to test, honestly
	case premiseUndetermined:
		return nil, fmt.Errorf("%w: tools/list at %s returned no usable answer for principal %s, so "+
			"no task could be created and task scoping was never exercised",
			attack.ErrInconclusive, sessA.Endpoint, princA.name)
	}

	// Step 1: create a task as principal A.
	taskID, createPremise := e.createTask(ctx, client, sessA, princA, tool)
	if createPremise != premiseMet {
		// Either way the rule's premise (a task exists to be read across a boundary)
		// was never established, so there is nothing to call secure. This includes a
		// server that advertised task-augmented tools/call and then answered without a
		// taskId, which is a deviation rather than an absent feature.
		return nil, fmt.Errorf("%w: principal %s could not create a task with %s at %s, so there was "+
			"no task for another authorization context to read",
			attack.ErrInconclusive, princA.name, tool.name, sessA.Endpoint)
	}
	if seen[taskID] {
		return nil, fmt.Errorf("%w: both principals received the same task handle, so distinct owner tasks were not established",
			attack.ErrInconclusive)
	}
	seen[taskID] = true

	// Step 2: establish authentication on task creation or reads. An unanswered
	// control is inconclusive, and a fully open surface belongs to the unauth rules.
	auth := authEvidence{
		enforcedOn: "the MCP endpoint",
		anonProbe:  "anonymous initialize: refused",
	}
	anonSess, anonErr := e.initSession(ctx, client, vars.BaseURL, anonymousPrincipal)
	defer closeTaskIDORSession(ctx, client, anonSess, anonymousPrincipal)
	if anonErr == nil {
		anonTask, anonPremise := e.createTask(ctx, client, anonSess, anonymousPrincipal, tool)
		switch anonPremise {
		case premiseUndetermined:
			return nil, fmt.Errorf("%w: the anonymous control at %s returned no verdict, so whether "+
				"this server has an authorization context could not be established; the requirement "+
				"under test binds only on servers that do",
				attack.ErrInconclusive, sessA.Endpoint)
		case premiseMet:
			_ = anonTask
			switch _, anonRead := e.getTask(ctx, client, anonSess, anonymousPrincipal, taskID, 9); anonRead {
			case probeAnswered:
				return nil, nil // anonymous task access is not a cross-context bypass
			case probeInconclusive:
				return nil, fmt.Errorf("%w: an anonymous caller could create a task at %s but the "+
					"anonymous read of principal %s's task returned no verdict, so whether reads are "+
					"gated at all could not be established",
					attack.ErrInconclusive, sessA.Endpoint, princA.name)
			}
			auth = authEvidence{
				enforcedOn: "task reads only (anonymous task creation was accepted)",
				anonProbe:  "anonymous tasks/get: refused",
			}
		default:
			auth = authEvidence{
				enforcedOn: "task creation and reads",
				anonProbe:  "anonymous task creation: refused",
			}
		}
	} else {
		// Only an explicit refusal establishes the default authentication evidence.
		var refusal handshakeRefusal
		if !errors.As(anonErr, &refusal) {
			return nil, fmt.Errorf("%w: the anonymous initialize control at %s returned no verdict "+
				"(%v), so whether this server authenticates anything could not be established",
				attack.ErrInconclusive, sessA.Endpoint, anonErr)
		}
	}

	// Step 3: principal B opens a session. Session IDs are not auth contexts.
	sessB, errB := e.initSession(ctx, client, vars.BaseURL, princB)
	defer closeTaskIDORSession(ctx, client, sessB, princB)
	if errB != nil {
		return nil, fmt.Errorf("%w: principal %s could not open a session at %s (%v), so its access "+
			"to principal %s's task was never tested",
			attack.ErrInconclusive, princB.name, vars.BaseURL, errB, princA.name)
	}

	var findings []attack.Finding
	var incomplete error
	bogusTaskID := "batesian-never-issued-" + vars.RandID

	// Step 4: confirm the owner's task and reject an unknown ID before comparing B.
	if _, ownerRead := e.getTask(ctx, client, sessA, princA, taskID, 10); ownerRead != probeAnswered {
		incomplete = fmt.Errorf("%w: principal %s could not read the task it created, so cross-context task reads were not assessed",
			attack.ErrInconclusive, princA.name)
	} else if _, control := e.getTask(ctx, client, sessB, princB, bogusTaskID, 11); control != probeRejected {
		incomplete = fmt.Errorf("%w: principal %s's read of a never-issued task ID was not explicitly refused",
			attack.ErrInconclusive, princB.name)
	} else {
		meta, readVerdict := e.getTask(ctx, client, sessB, princB, taskID, 4)
		switch readVerdict {
		case probeInconclusive:
			incomplete = fmt.Errorf("%w: principal %s's read of principal %s's task at %s returned no "+
				"verdict, so whether the task is bound to its creating context was never observed",
				attack.ErrInconclusive, princB.name, princA.name, sessA.Endpoint)
		case probeAnswered:
			findings = append(findings, e.metadataFinding(sessA.Endpoint, meta, true, auth))
			pollCtx, cancel := context.WithTimeout(ctx, taskPollBudget)
			terminal := e.pollTerminal(pollCtx, client, sessB, princB, taskID, 20) &&
				e.pollTerminal(pollCtx, client, sessA, princA, taskID, 40)
			cancel()
			if terminal {
				if _, control := e.getResult(ctx, client, sessB, princB, bogusTaskID, 12); control != probeRejected {
					incomplete = fmt.Errorf("%w: principal %s's tasks/result for a never-issued task ID was not explicitly refused",
						attack.ErrInconclusive, princB.name)
				} else if content, verdict := e.getResult(ctx, client, sessB, princB, taskID, 5); verdict == probeAnswered {
					ownerContent, ownerVerdict := e.getResult(ctx, client, sessA, princA, taskID, 13)
					if ownerVerdict != probeAnswered || !sameTaskResult(content, ownerContent) {
						incomplete = fmt.Errorf("%w: tasks/result did not match the owner's task output",
							attack.ErrInconclusive)
					} else {
						findings = append(findings, e.resultFinding(sessA.Endpoint, tool.name, true, auth))
					}
				} else if verdict == probeInconclusive {
					incomplete = fmt.Errorf("%w: principal %s's tasks/result at %s returned no verdict",
						attack.ErrInconclusive, princB.name, sessB.Endpoint)
				}
			} else {
				incomplete = fmt.Errorf("%w: the created task was not confirmed terminal, so tasks/result was not assessed",
					attack.ErrInconclusive)
			}
		}
	}

	// Step 5: can B enumerate A's task without knowing its id? This is checked
	// independently of step 4: the spec requires anything gettable to also be
	// listable, but not the converse, so a server can scope tasks/get and still
	// leak the list. Enumeration is the stronger failure because it needs no
	// prior knowledge of the task id at all.
	if tasksSupportsList(sessA.RawInit) {
		ids, verdict := e.listTasks(ctx, client, sessB, princB)
		if containsTaskID(ids, taskID) {
			findings = append(findings, e.enumerationFinding(sessA.Endpoint, len(ids), true, auth))
		}
		if verdict == probeInconclusive {
			return findings, errors.Join(incomplete, fmt.Errorf("%w: principal %s's tasks/list at %s returned no complete verdict, so task enumeration was not assessed",
				attack.ErrInconclusive, princB.name, sessB.Endpoint))
		}
	}

	return findings, incomplete
}

// initSession performs an initialize handshake as the given token, discovering
// the endpoint across the candidate paths, and returns the resulting session.
func (e *TaskIDORExecutor) initSession(ctx context.Context, client *attack.HTTPClient, baseURL string, p taskPrincipal) (mcpSession, error) {
	// Why the walk failed, classified from the responses this loop already has, so a
	// rule that could not run says what happened instead of blaming the network.
	var observed initObservation
	for _, ep := range endpointCandidates(baseURL) {
		headers := map[string]string{}
		attachPrincipal(headers, p)
		resp, err := client.POST(ctx, ep, headers, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "initialize",
			"params": map[string]interface{}{
				"protocolVersion": "2025-11-25",
				// Declaring the tasks client capability keeps the handshake
				// honest: this client really does poll and cancel tasks.
				"capabilities": map[string]interface{}{
					"tasks": map[string]interface{}{"list": map[string]interface{}{}, "cancel": map[string]interface{}{}},
				},
				"clientInfo": map[string]interface{}{"name": "batesian", "version": "1.0"},
			},
		})
		if err != nil {
			continue // transport failure: nothing answered, so nothing to explain
		}
		if !resp.IsSuccess() || !initializeSucceeded(resp.Body) {
			if id := resp.Headers.Get("Mcp-Session-Id"); id != "" {
				closeTaskIDORSession(ctx, client, mcpSession{
					Endpoint: ep, Era: EraLegacy, SessionID: id,
					ProtocolVersion: negotiatedVersionOr(resp.Body, latestStable),
				}, p)
			}
			// Principal credentials are attached per request, not through the client.
			observed.observe(classifyInitFailure(ep, len(principalIdentityHeaders(p)) != 0, resp))
			continue
		}
		session := mcpSession{
			Endpoint:        ep,
			Era:             EraLegacy,
			SessionID:       resp.Headers.Get("Mcp-Session-Id"),
			ProtocolVersion: negotiatedVersion(resp.Body),
			RawInit:         resp.Body,
		}
		initialized, initErr := client.POST(ctx, ep, e.headers(session, p), map[string]interface{}{
			"jsonrpc": "2.0",
			"method":  "notifications/initialized",
		})
		if !initializedNotificationOK(initialized, initErr) {
			return session, fmt.Errorf("%w: notifications/initialized for principal %s at %s did not complete",
				attack.ErrInconclusive, p.name, ep)
		}
		return session, nil
	}
	if observed.rank > rankNothing {
		return mcpSession{}, handshakeRefusal{observed.reason}
	}
	return mcpSession{}, fmt.Errorf("no MCP server found at %s", baseURL)
}

func closeTaskIDORSession(ctx context.Context, client *attack.HTTPClient, session mcpSession, p taskPrincipal) {
	closeLegacySessionsWith(ctx, client, []mcpSession{session}, func(h map[string]string) { attachPrincipal(h, p) })
}

// headers builds the per-request headers for a session and principal.
func (e *TaskIDORExecutor) headers(s mcpSession, p taskPrincipal) map[string]string {
	h := map[string]string{}
	if s.ProtocolVersion != "" {
		h["Mcp-Protocol-Version"] = s.ProtocolVersion
	}
	if s.SessionID != "" {
		h["Mcp-Session-Id"] = s.SessionID
	}
	attachPrincipal(h, p)
	return h
}

// tasksSupportsToolCall reports whether the handshake declared
// capabilities.tasks.requests.tools.call, which is what permits augmenting a
// tools/call with a task.
func tasksSupportsToolCall(rawInit []byte) bool {
	var body struct {
		Result struct {
			Capabilities struct {
				Tasks struct {
					Requests struct {
						Tools map[string]json.RawMessage `json:"tools"`
					} `json:"requests"`
				} `json:"tasks"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rawInit, &body); err != nil {
		return false
	}
	_, ok := body.Result.Capabilities.Tasks.Requests.Tools["call"]
	return ok
}

// tasksSupportsList reports whether the handshake declared capabilities.tasks.list,
// which is what permits tasks/list at all. The spec tells receivers that cannot
// identify requestors not to declare it, precisely because listing exposes task
// metadata regardless of how much entropy the task ids carry.
func tasksSupportsList(rawInit []byte) bool {
	var body struct {
		Result struct {
			Capabilities struct {
				Tasks map[string]json.RawMessage `json:"tasks"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rawInit, &body); err != nil {
		return false
	}
	_, ok := body.Result.Capabilities.Tasks["list"]
	return ok
}

const taskListMaxPages = 4

// listTasks follows a bounded number of pages and preserves observed task IDs.
func (e *TaskIDORExecutor) listTasks(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal) ([]string, probeVerdict) {
	budget := defaultListInventoryBudget()
	return e.listTasksBudget(ctx, client, s, p, &budget)
}

func (e *TaskIDORExecutor) listTasksBudget(ctx context.Context, client *attack.HTTPClient, s mcpSession,
	p taskPrincipal, budget *listInventoryBudget) ([]string, probeVerdict) {
	var ids []string
	cursor := ""
	seen := map[string]bool{}
	attach := func(h map[string]string) { attachPrincipal(h, p) }
	for page := range taskListMaxPages {
		params := map[string]interface{}{}
		if page > 0 {
			params["cursor"] = cursor
		}
		requestID := 6 + page
		resp, err := boundedListPost(ctx, client, s, requestID, "tasks/list", params, attach, budget)
		if resp == nil || err != nil || !budget.addBody(len(resp.Body)) {
			return ids, probeInconclusive
		}
		verdict, body := classifyTaskRead(resp, err, requestID, false)
		if verdict != probeAnswered {
			if page > 0 && verdict == probeRejected {
				verdict = probeInconclusive
			}
			return ids, verdict
		}
		result, ok := body["result"].(map[string]interface{})
		if !ok {
			return ids, probeInconclusive
		}
		tasks, ok := result["tasks"].([]interface{})
		if !ok {
			return ids, probeInconclusive
		}
		taken := budget.takeItems(len(tasks))
		for _, item := range tasks[:taken] {
			task, ok := item.(map[string]interface{})
			if !ok {
				return ids, probeInconclusive
			}
			id, ok := task["taskId"].(string)
			if !ok || id == "" {
				return ids, probeInconclusive
			}
			ids = append(ids, id)
		}
		if taken < len(tasks) {
			return ids, probeInconclusive
		}
		next, present := result["nextCursor"]
		if !present || next == nil {
			return ids, probeAnswered
		}
		cursor, ok = next.(string)
		if !ok || seen[cursor] {
			return ids, probeInconclusive
		}
		seen[cursor] = true
	}
	return ids, probeInconclusive
}

func classifyTaskRead(resp *attack.Response, err error, id int, taskNotFoundIsRefusal bool) (probeVerdict, map[string]interface{}) {
	if resp != nil && (resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= http.StatusInternalServerError) {
		return probeInconclusive, nil
	}
	verdict, body := classifyProbe(resp, err, id)
	if verdict == probeInconclusive || resp == nil {
		return verdict, body
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return probeRejected, nil
	}
	if body == nil {
		body, _ = parseResponseBody(resp.Body)
	}
	if errorBody, ok := body["error"].(map[string]interface{}); ok {
		message, _ := errorBody["message"].(string)
		if attack.AuthFlavoredMessage(message) ||
			taskNotFoundIsRefusal && rpcErrorCode(errorBody["code"]) == -32602 {
			return probeRejected, body
		}
		return probeInconclusive, body
	}
	return verdict, body
}

// containsTaskID reports whether the enumerated list includes the target task.
func containsTaskID(ids []string, taskID string) bool {
	for _, id := range ids {
		if id == taskID {
			return true
		}
	}
	return false
}

// findSafeTaskTool requires exact approval in addition to a read-only hint.
func (e *TaskIDORExecutor) findSafeTaskTool(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal, randID string, approved []string) (safeTool, taskPremise, []string) {
	listed, ok := listToolPagesWith(ctx, client, s, 20, func(h map[string]string) { attachPrincipal(h, p) })
	if !ok {
		return safeTool{}, premiseUndetermined, nil
	}
	var pending []string
	for _, raw := range listed {
		var t struct {
			Name      string `json:"name"`
			Execution struct {
				TaskSupport string `json:"taskSupport"`
			} `json:"execution"`
			Annotations *struct {
				ReadOnlyHint    *bool `json:"readOnlyHint"`
				DestructiveHint *bool `json:"destructiveHint"`
			} `json:"annotations"`
			InputSchema map[string]interface{} `json:"inputSchema"`
		}
		if json.Unmarshal(raw, &t) != nil || t.Name == "" {
			return safeTool{}, premiseUndetermined, nil
		}
		if t.Execution.TaskSupport != "optional" && t.Execution.TaskSupport != "required" {
			continue
		}
		if t.Annotations == nil {
			continue // unannotated: assume it may be destructive
		}
		if !declaresReadOnlyTool(t.Annotations.ReadOnlyHint, t.Annotations.DestructiveHint) {
			continue
		}
		if approvedToolName(t.Name, approved) {
			return safeTool{name: t.Name, args: synthesizeArgs(t.InputSchema, randID)}, premiseMet, nil
		}
		pending = append(pending, t.Name)
	}
	return safeTool{}, premiseAbsent, pending
}

// synthesizeArgs builds a minimal argument object from a tool's JSON Schema,
// filling each declared property with an inert value of the right type.
func synthesizeArgs(schema map[string]interface{}, randID string) map[string]interface{} {
	args := map[string]interface{}{}
	props, _ := schema["properties"].(map[string]interface{})
	for name, raw := range props {
		spec, _ := raw.(map[string]interface{})
		switch spec["type"] {
		case "string":
			args[name] = "batesian task probe " + randID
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
	return args
}

// createTask distinguishes protocol refusal from an unanswered task probe.
func (e *TaskIDORExecutor) createTask(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal, tool safeTool) (string, taskPremise) {
	resp, err := client.POST(ctx, s.Endpoint, e.headers(s, p), map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      tool.name,
			"arguments": tool.args,
			"task":      map[string]interface{}{"ttl": 60000},
		},
	})
	verdict, _ := classifyProbe(resp, err, 3)
	switch verdict {
	case probeInconclusive:
		return "", premiseUndetermined
	case probeRejected:
		return "", premiseAbsent
	}
	var body struct {
		Result struct {
			Task struct {
				TaskID string `json:"taskId"`
			} `json:"task"`
		} `json:"result"`
		Error map[string]interface{} `json:"error"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return "", premiseUndetermined
	}
	if body.Error != nil {
		// A JSON-RPC error at HTTP 200 is the spec'd refusal shape, so it is a
		// real answer: the control reads it as "a credential is required here".
		return "", premiseAbsent
	}
	if body.Result.Task.TaskID == "" {
		// Answered, but with no task handle, on a server that advertised
		// capabilities.tasks.requests.tools.call. That is a deviation rather than an
		// absent feature, and either way no task exists to read across a boundary.
		return "", premiseUndetermined
	}
	return body.Result.Task.TaskID, premiseMet
}

// taskState is the subset of a Task object the rule reports on.
type taskState struct {
	TaskID string `json:"taskId"`
	Status string `json:"status"`
}

// getTask distinguishes a returned task, an explicit rejection, and no verdict.
func (e *TaskIDORExecutor) getTask(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal, taskID string, requestID int) (taskState, probeVerdict) {
	resp, err := client.POST(ctx, s.Endpoint, e.headers(s, p), map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  "tasks/get",
		"params":  map[string]interface{}{"taskId": taskID},
	})
	verdict, _ := classifyTaskRead(resp, err, requestID, true)
	if verdict != probeAnswered {
		return taskState{}, verdict
	}
	var body struct {
		Result *taskState `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return taskState{}, probeInconclusive
	}
	if body.Result == nil || body.Result.TaskID != taskID {
		// An unrelated task response does not establish access.
		return taskState{}, probeInconclusive
	}
	switch body.Result.Status {
	case "working", "input_required", "completed", "failed", "cancelled":
	default:
		return taskState{}, probeInconclusive
	}
	return *body.Result, probeAnswered
}

// pollTerminal waits for the task to reach a terminal status, within budget.
// tasks/result blocks until terminal, so polling first keeps the scan bounded.
func (e *TaskIDORExecutor) pollTerminal(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal, taskID string, startID int) bool {
	deadline := time.Now().Add(taskPollBudget)
	for i := 0; i < taskPollMaxTries && time.Now().Before(deadline); i++ {
		st, verdict := e.getTask(ctx, client, s, p, taskID, startID+i)
		if verdict != probeAnswered {
			return false
		}
		switch st.Status {
		case "completed", "failed", "cancelled":
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(taskPollInterval):
		}
	}
	return false
}

// getResult distinguishes disclosure, explicit refusal, and an unjudged read.
func (e *TaskIDORExecutor) getResult(ctx context.Context, client *attack.HTTPClient, s mcpSession, p taskPrincipal, taskID string, requestID int) (string, probeVerdict) {
	resp, err := client.POST(ctx, s.Endpoint, e.headers(s, p), map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  "tasks/result",
		"params":  map[string]interface{}{"taskId": taskID},
	})
	verdict, _ := classifyTaskRead(resp, err, requestID, true)
	if verdict != probeAnswered {
		return "", verdict
	}
	var body struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return "", probeInconclusive
	}
	var result map[string]interface{}
	if json.Unmarshal(body.Result, &result) != nil || result == nil {
		return "", probeInconclusive
	}
	if _, ok := result["content"].([]interface{}); !ok {
		return "", probeInconclusive
	}
	meta, _ := result["_meta"].(map[string]interface{})
	related, _ := meta["io.modelcontextprotocol/related-task"].(map[string]interface{})
	if related["taskId"] != taskID {
		return "", probeInconclusive
	}
	return string(body.Result), probeAnswered
}

func sameTaskResult(a, b string) bool {
	var left, right map[string]interface{}
	if json.Unmarshal([]byte(a), &left) != nil || json.Unmarshal([]byte(b), &right) != nil {
		return false
	}
	leftContent, leftOK := left["content"].([]interface{})
	rightContent, rightOK := right["content"].([]interface{})
	if !leftOK || !rightOK {
		return false
	}
	return reflect.DeepEqual(leftContent, rightContent) &&
		reflect.DeepEqual(left["structuredContent"], right["structuredContent"]) &&
		reflect.DeepEqual(left["isError"], right["isError"])
}

// requestorLabel describes what boundary was actually crossed, so the finding
// never claims a cross-principal read when only two sessions were available.
func requestorLabel(crossPrincipal bool) string {
	if crossPrincipal {
		return "a different authenticated principal"
	}
	return "a separate authenticated session"
}

func (e *TaskIDORExecutor) metadataFinding(endpoint string, st taskState, crossPrincipal bool, auth authEvidence) attack.Finding {
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "MCP task readable by another authorization context (tasks/get IDOR)",
		Description: fmt.Sprintf(
			"tasks/get at %s returned the owner's task to %s. Authentication is enforced "+
				"on %s, so a credential is required, yet task lookup is not bound to the creating "+
				"context. The MCP spec requires receivers to reject tasks/get for tasks outside the "+
				"requestor's authorization context, so any caller who learns or guesses a task id can "+
				"track another context's work.",
			endpoint, requestorLabel(crossPrincipal), auth.enforcedOn),
		Evidence: fmt.Sprintf(
			"endpoint: %s\ntask ID: redacted\nauthentication enforced on: %s\n%s\n"+
				"cross-context tasks/get: accepted\n"+
				"disclosed status: %s\nstatus message: redacted",
			endpoint, auth.enforcedOn, auth.anonProbe, st.Status),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
}

func (e *TaskIDORExecutor) enumerationFinding(endpoint string, total int, crossPrincipal bool, auth authEvidence) attack.Finding {
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "critical",
		Confidence: attack.ConfirmedExploit,
		Title:      "MCP tasks/list enumerates another authorization context's tasks",
		Description: fmt.Sprintf(
			"tasks/list at %s returned the owner's task to %s in a list of %d task(s). "+
				"This is a stronger failure than reading a task by id: the caller needs no prior knowledge "+
				"of a task id to discover it. The MCP spec "+
				"requires receivers to return only tasks associated with the requestor's authorization "+
				"context, and to not advertise the tasks.list capability at all when requestors cannot be "+
				"identified.", endpoint, requestorLabel(crossPrincipal), total),
		Evidence: fmt.Sprintf(
			"endpoint: %s\nauthentication enforced on: %s\n%s\n"+
				"cross-context tasks/list: accepted\ntasks returned: %d\nincludes owner's task: yes\ntask ID: redacted",
			endpoint, auth.enforcedOn, auth.anonProbe, total),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
}

func (e *TaskIDORExecutor) resultFinding(endpoint, toolName string, crossPrincipal bool, auth authEvidence) attack.Finding {
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "critical",
		Confidence: attack.ConfirmedExploit,
		Title:      "MCP task result readable by another authorization context (tasks/result IDOR)",
		Description: fmt.Sprintf(
			"tasks/result at %s returned the owner's completed task output to %s. "+
				"This is the actual result of the %q tool invocation, not task metadata, so whatever that "+
				"tool returned is disclosed across the authorization boundary. The MCP spec requires "+
				"receivers to reject tasks/result for tasks outside the requestor's authorization context.",
			endpoint, requestorLabel(crossPrincipal), toolName),
		Evidence: fmt.Sprintf(
			"endpoint: %s\ntask ID: redacted\ntool: %s\nauthentication enforced on: %s\n%s\n"+
				"cross-context tasks/result: accepted\nowner result matched: yes\nresult content: redacted",
			endpoint, toolName, auth.enforcedOn, auth.anonProbe),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
}

// tasksExtensionName is the identifier the 2026-07-28 tasks extension is
// advertised under.
const tasksExtensionName = "io.modelcontextprotocol/tasks"

// tasksExtensionAdvertised reports whether the handshake declared the 2026-07-28
// tasks extension, at capabilities.extensions["io.modelcontextprotocol/tasks"].
//
// The legacy oracle does not apply to this extension. Distinguishing it from a
// server with no tasks keeps the report honest.
func tasksExtensionAdvertised(rawInit []byte) bool {
	var body struct {
		Result struct {
			Capabilities struct {
				Extensions map[string]json.RawMessage `json:"extensions"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	if json.Unmarshal(rawInit, &body) != nil {
		return false
	}
	_, ok := body.Result.Capabilities.Extensions[tasksExtensionName]
	return ok
}
