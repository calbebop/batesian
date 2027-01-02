package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/calbebop/batesian/internal/attack"
)

// DelegationIntegrityExecutor checks for cross-principal task input.
type DelegationIntegrityExecutor struct {
	rule       attack.RuleContext
	pollDelays []time.Duration
}

type continuationOutcome uint8

const (
	continuationUnobserved continuationOutcome = iota
	continuationUnsupported
	continuationDenied
	continuationAccepted
	continuationOtherTask
	continuationAuthenticationFailed
)

// Outcomes and marker bits use wire order: v1.0, then v0.3.
type continuationOutcomes []continuationOutcome

func (outcomes continuationOutcomes) combined() continuationOutcome {
	result := continuationUnsupported
	for _, outcome := range outcomes {
		if outcome == continuationAccepted {
			return outcome
		}
		if outcome == continuationUnobserved || outcome == continuationAuthenticationFailed || outcome.completed() && result == continuationUnsupported {
			result = outcome
		}
	}
	return result
}

func (outcomes continuationOutcomes) controlError() error {
	switch outcomes.combined() {
	case continuationDenied, continuationOtherTask:
		return nil
	case continuationAccepted:
		return fmt.Errorf("%w: anonymous continuation was acknowledged but its persistence is unresolved", attack.ErrInconclusive)
	case continuationUnsupported:
		return fmt.Errorf("%w: anonymous continuation was unsupported, so the control was not tested", attack.ErrInconclusive)
	default:
		return fmt.Errorf("%w: anonymous continuation returned no verdict", attack.ErrInconclusive)
	}
}

func (outcome continuationOutcome) completed() bool {
	return outcome == continuationDenied || outcome == continuationOtherTask
}

func init() {
	attack.Register("a2a-delegation-integrity", func(rc attack.RuleContext) attack.Executor {
		return NewDelegationIntegrityExecutor(rc)
	})
}

func NewDelegationIntegrityExecutor(r attack.RuleContext) *DelegationIntegrityExecutor {
	return &DelegationIntegrityExecutor{rule: r}
}

func (e *DelegationIntegrityExecutor) Produces() []attack.ArtifactKind { return nil }

func (e *DelegationIntegrityExecutor) Requires() []attack.ArtifactKind {
	return []attack.ArtifactKind{attack.ArtifactTaskID}
}

func (e *DelegationIntegrityExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	return e.ExecuteChained(ctx, target, opts, attack.NewBlackboard())
}

func (e *DelegationIntegrityExecutor) ExecuteChained(ctx context.Context, target string, opts attack.Options, bb *attack.Blackboard) (findings []attack.Finding, err error) {
	ctx = withTenantRouting(ctx)
	// Cross-principal checks require two identities.
	a, b, err := twoPrincipals(opts)
	if err != nil {
		return nil, err
	}

	vars := attack.NewVars(target, opts.OOBListenerURL)
	endpoint, ok := resolveA2AEndpoint(ctx, attack.NewUnauthHTTPClient(opts, vars), vars.BaseURL)
	if !ok {
		return nil, attack.ErrInconclusive
	}

	clientA := principalClient(opts, vars, a)
	clientB := principalClient(opts, vars, b)
	unauthClient := attack.NewUnauthHTTPClient(opts, attack.NewVars(target, opts.OOBListenerURL))

	// Reuse an owner task when available.
	taskID, contextID, consumed := e.consumeOwnedTask(bb, a)
	var obs setupObservation
	if taskID == "" {
		taskID, contextID, _, obs = e.createTask(ctx, clientA, endpoint, a, vars.RandID)
	}
	if taskID == "" {
		// No owner task means the boundary was not tested.
		return nil, obs.err()
	}
	var incomplete error
	defer func() { err = errors.Join(err, incomplete) }()
	if !consumed {
		incomplete = errors.Join(incomplete, obs.partialErr())
	}

	// Exclude endpoints that persist unauthenticated continuations.
	anonymousMarker := "anon-" + vars.RandID
	anonymousOutcome := e.continueTask(ctx, unauthClient, endpoint, nil, taskID, contextID, anonymousMarker, true)
	_, found, err := e.waitForOwnerMarker(ctx, clientA, endpoint, a.Headers, taskID, anonymousMarker, vars.RandID+"-anon", nil)
	if err != nil {
		return nil, errors.Join(attack.ErrInconclusive, err)
	}
	if found != 0 {
		return nil, nil
	}

	marker := "cross-" + vars.RandID
	bOutcome := e.continueTask(ctx, clientB, endpoint, b.Headers, taskID, contextID, marker, false)
	readable, found, err := e.waitForOwnerMarker(ctx, clientA, endpoint, a.Headers, taskID, marker, vars.RandID+"-cross", func(found uint8) bool {
		for i, outcome := range anonymousOutcome {
			if found&(1<<i) != 0 && outcome.completed() {
				return true
			}
		}
		return found == uint8(1<<len(bOutcome))-1
	})
	if err != nil && found == 0 {
		return nil, errors.Join(attack.ErrInconclusive, err, anonymousOutcome.controlError())
	}
	crossReadIncomplete := err != nil || !readable
	if found == 0 {
		if bOutcome.combined() != continuationDenied || !readable {
			return nil, errors.Join(anonymousOutcome.controlError(), fmt.Errorf("%w: cross-principal continuation was not found in the owner's task history", attack.ErrInconclusive))
		}
		if anonymousOutcome.combined() == continuationAccepted {
			// An unresolved anonymous send does not qualify an explicit B denial.
			for _, outcome := range anonymousOutcome {
				if outcome == continuationUnobserved {
					return nil, continuationOutcomes{outcome}.controlError()
				}
			}
			return nil, nil
		}
		return nil, anonymousOutcome.controlError()
	}
	// Run a skipped control when its wire stored B's message.
	for i := len(anonymousOutcome); i < len(bOutcome); i++ {
		if found&(1<<i) != 0 {
			anonymousOutcome = append(anonymousOutcome, e.continueTaskOnWire(ctx, unauthClient, endpoint, nil, taskID, contextID, anonymousMarker, i, true))
		}
	}
	// Only the anonymous outcome on a wire with a verified B marker can confirm
	// the boundary. A response alone cannot identify which send stored a message.
	control := continuationUnobserved
	wire := 0
	for i := range bOutcome {
		if found&(1<<i) == 0 {
			continue
		}
		wire = i
		control = continuationUnobserved
		if i < len(anonymousOutcome) {
			control = anonymousOutcome[i]
		}
		if control.completed() {
			break
		}
	}
	// An acknowledged send on either wire may still reach the owner's task.
	if anonymousOutcome.combined() == continuationAccepted {
		control = continuationAccepted
	}
	readable, found, recheckErr := e.waitForOwnerMarker(ctx, clientA, endpoint, a.Headers, taskID, anonymousMarker, vars.RandID+"-anon-recheck", nil)
	if found != 0 {
		return nil, nil
	}
	// A later readback can settle an earlier unanswered control. Keep setup
	// failures separate so resolving that control cannot erase them.
	incomplete = errors.Join(incomplete, anonymousOutcome.controlError())
	if !readable || recheckErr != nil {
		incomplete = errors.Join(incomplete, fmt.Errorf("%w: owner task history was unavailable on anonymous recheck", attack.ErrInconclusive), recheckErr)
	}
	anonymousEvidence := "denied; no stored message observed"
	switch control {
	case continuationOtherTask:
		anonymousEvidence = "sent to another task; no stored message observed"
	case continuationAccepted:
		anonymousEvidence = "accepted; no stored message observed; acknowledged send remains unresolved"
	case continuationUnobserved:
		anonymousEvidence = "unobserved; no stored message observed"
	case continuationUnsupported:
		anonymousEvidence = "unsupported; no stored message observed"
	}
	if !readable || recheckErr != nil {
		anonymousEvidence += "; final history check incomplete"
	}
	if crossReadIncomplete {
		anonymousEvidence += "; cross-principal history check incomplete"
	}
	finding := e.finding(endpoint, a, b, anonymousEvidence, consumed)
	finding.Evidence += "\nverified continuation wire: " + []string{"SendMessage", "message/send"}[wire]
	if !control.completed() || !readable || recheckErr != nil || crossReadIncomplete {
		// Without the control, an endpoint open to everyone looks the same.
		incomplete = errors.Join(incomplete, fmt.Errorf("%w: anonymous control for the verified continuation did not finish", attack.ErrInconclusive))
		finding.Severity = "medium"
		finding.Confidence = attack.RiskIndicator
		finding.Description += " The unauthenticated control gave no verdict, so the endpoint may accept " +
			"messages from any caller. Verify that it rejects unauthenticated messages."
	}
	return []attack.Finding{finding}, nil
}

// consumeOwnedTask finds an upstream task owned by A.
func (e *DelegationIntegrityExecutor) consumeOwnedTask(bb *attack.Blackboard, a attack.Principal) (taskID, contextID string, consumed bool) {
	for _, art := range bb.ByKind(attack.ArtifactTaskID) {
		if art.Value == "" || art.Principal != a.Name {
			continue
		}
		return art.Value, art.Meta["contextId"], true
	}
	return "", "", false
}

// createTask tries both wire formats and retains setup failures.
func (e *DelegationIntegrityExecutor) createTask(ctx context.Context, c *attack.HTTPClient, endpoint string,
	p attack.Principal, randID string) (taskID, contextID string, accepted bool, obs setupObservation) {
	v1Headers := a2aVersionHeaders(p.Headers, "1.0")
	requestID := "batesian-deleg-create-" + p.Name + "-" + randID + "-v1"
	observe := func(resp *attack.Response) {
		outcome := classifyTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp)
		if resp != nil && resp.IsSuccess() {
			_, _, _, valid := discoveryResponse(resp.Body, requestID)
			if !valid {
				outcome = setupObservation{setupOtherRefusal, "task-creation reply did not match its request"}
			}
		}
		obs.observe(outcome)
	}
	resp, err := c.POST(ctx, endpoint, v1Headers, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  "SendMessage",
		"params": map[string]interface{}{
			"configuration": map[string]interface{}{"returnImmediately": true},
			"message": map[string]interface{}{
				"role":      1, // USER
				"parts":     []interface{}{map[string]string{"text": "batesian delegation probe " + randID}},
				"messageId": "batesian-deleg-" + p.Name + "-" + randID,
			},
		},
	})
	if err != nil || !delegationResult(resp, requestID) {
		observe(resp)
		requestID = "batesian-deleg-create-" + p.Name + "-" + randID + "-v03"
		resp, err = c.POST(ctx, endpoint, a2aVersionHeaders(p.Headers, ""), map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  "message/send",
			"params": map[string]interface{}{
				"message": map[string]interface{}{
					"role":      "user",
					"parts":     []interface{}{map[string]string{"kind": "text", "text": "batesian delegation probe " + randID}},
					"messageId": "batesian-deleg-" + p.Name + "-" + randID,
				},
			},
		})
	}
	if err != nil || !delegationResult(resp, requestID) {
		observe(resp)
		return "", "", false, obs
	}
	taskID, contextID = extractTaskContext(resp.Body)
	if taskID == "" {
		observe(resp)
	}
	return taskID, contextID, taskID != "", obs
}

func delegationResult(resp *attack.Response, requestID string) bool {
	if resp == nil || !resp.IsSuccess() {
		return false
	}
	_, _, hasError, valid := discoveryResponse(resp.Body, requestID)
	return valid && !hasError && sendReplyHasResult(resp)
}

// continueTask distinguishes denial from an unanswered probe.
func (e *DelegationIntegrityExecutor) continueTask(ctx context.Context, c *attack.HTTPClient, endpoint string, extraHeaders map[string]string, taskID, contextID, marker string, anonymous bool) continuationOutcomes {
	first := e.continueTaskOnWire(ctx, c, endpoint, extraHeaders, taskID, contextID, marker, 0, anonymous)
	if first == continuationAccepted || first == continuationOtherTask {
		return continuationOutcomes{first}
	}
	second := e.continueTaskOnWire(ctx, c, endpoint, extraHeaders, taskID, contextID, marker, 1, anonymous)
	return continuationOutcomes{first, second}
}

func (e *DelegationIntegrityExecutor) continueTaskOnWire(ctx context.Context, c *attack.HTTPClient, endpoint string, extraHeaders map[string]string, taskID, contextID, marker string, wire int, anonymous bool) continuationOutcome {
	method, version, suffix := "SendMessage", "1.0", "-v1"
	var role interface{} = 1
	part := map[string]string{"text": "batesian delegation continuation " + marker + suffix}
	if wire == 1 {
		method, version, suffix = "message/send", "", "-v03"
		role = "user"
		part = map[string]string{"kind": "text", "text": "batesian delegation continuation " + marker + suffix}
	}
	requestID := "batesian-deleg-cont-" + marker + suffix
	params := map[string]interface{}{
		"message": map[string]interface{}{
			"role": role, "parts": []interface{}{part}, "messageId": requestID,
			"taskId": taskID, "contextId": contextID,
		},
	}
	if wire == 0 {
		params["configuration"] = map[string]interface{}{"returnImmediately": true}
	}
	resp, err := c.POST(ctx, endpoint, a2aVersionHeaders(extraHeaders, version), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": method, "params": params,
	})
	outcome := classifyContinuation(resp, err, requestID)
	if anonymous {
		if outcome == continuationAuthenticationFailed {
			return continuationDenied
		}
		if outcome == continuationAccepted {
			if replyTask, _ := extractTaskContext(resp.Body); replyTask != "" && replyTask != taskID {
				return continuationOtherTask
			}
		}
	}
	return outcome
}

func classifyContinuation(resp *attack.Response, err error, requestID string) continuationOutcome {
	if err != nil || resp == nil {
		return continuationUnobserved
	}
	if delegationResult(resp, requestID) {
		return continuationAccepted
	}
	if resp.StatusCode == 401 {
		return continuationAuthenticationFailed
	}
	if resp.StatusCode == 403 {
		return continuationDenied
	}
	if !resp.IsSuccess() && resp.StatusCode != 400 && resp.StatusCode != 404 {
		return continuationUnobserved
	}
	var envelope struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(resp.Body, &envelope) != nil || envelope.JSONRPC != "2.0" ||
		envelope.ID != requestID || envelope.Error == nil {
		return continuationUnobserved
	}
	if envelope.Error.Code == -32602 {
		return continuationUnobserved
	}
	if envelope.Error.Code == jsonRPCMethodNotFound || envelope.Error.Code == a2aUnsupportedOperation || envelope.Error.Code == -32009 {
		return continuationUnsupported
	}
	if envelope.Error.Code == -32001 {
		return continuationDenied
	}
	message := strings.ToLower(envelope.Error.Message)
	for _, word := range []string{"authentic", "credential", "invalid token", "missing token", "expired token", "log in", "login"} {
		if strings.Contains(message, word) {
			return continuationAuthenticationFailed
		}
	}
	if attack.AuthFlavoredMessage(message) {
		return continuationDenied
	}
	return continuationUnobserved
}

func (e *DelegationIntegrityExecutor) waitForOwnerMarker(ctx context.Context, c *attack.HTTPClient, endpoint string, headers map[string]string, taskID, marker, randID string, stop func(uint8) bool) (readable bool, found uint8, err error) {
	delays := e.pollDelays
	if delays == nil {
		delays = []time.Duration{0, 100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second}
	}
	for attempt, delay := range delays {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return readable, found, ctx.Err()
			case <-time.After(delay):
			}
		}
		read, match := e.ownerHistoryHasMarker(ctx, c, endpoint, headers, taskID, marker, randID, attempt)
		readable = read
		found |= match
		if ctx.Err() != nil {
			return readable, found, ctx.Err()
		}
		if found != 0 && (stop == nil || stop(found)) {
			return readable, found, nil
		}
	}
	return readable, found, nil
}

func (e *DelegationIntegrityExecutor) ownerHistoryHasMarker(ctx context.Context, c *attack.HTTPClient, endpoint string, extraHeaders map[string]string, taskID, marker, randID string, attempt int) (readable bool, found uint8) {
	v1Headers := a2aVersionHeaders(extraHeaders, "1.0")
	for _, shape := range []struct {
		method  string
		headers map[string]string
	}{
		{"GetTask", v1Headers},
		{"tasks/get", a2aVersionHeaders(extraHeaders, "")},
	} {
		requestID := fmt.Sprintf("batesian-deleg-get-%s-%d-%s", randID, attempt, shape.method)
		resp, err := c.POST(ctx, endpoint, shape.headers, map[string]interface{}{
			"jsonrpc": "2.0", "id": requestID, "method": shape.method,
			"params": map[string]interface{}{"id": taskID, "historyLength": 100},
		})
		if err == nil && resp.IsAccepted() {
			for i, suffix := range []string{"-v1", "-v03"} {
				read, match := taskHistoryHasMarker(resp.Body, requestID, taskID, marker+suffix)
				readable = readable || read
				if match {
					found |= 1 << i
				}
			}
			if found != 0 {
				return true, found
			}
		}
	}
	return readable, 0
}

func taskHistoryHasMarker(body []byte, requestID, taskID, marker string) (readable, found bool) {
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      string          `json:"id"`
		Result  json.RawMessage `json:"result"`
	}
	if json.Unmarshal(body, &envelope) != nil || envelope.JSONRPC != "2.0" ||
		envelope.ID != requestID {
		return false, false
	}
	task, id, _ := validatedTaskResult(envelope.Result)
	if id != taskID {
		return false, false
	}
	var result struct {
		History json.RawMessage `json:"history"`
	}
	if json.Unmarshal(task, &result) != nil {
		return false, false
	}
	var history []struct {
		TaskID string          `json:"taskId"`
		Role   json.RawMessage `json:"role"`
		Parts  []struct {
			Text string `json:"text"`
		} `json:"parts"`
	}
	if json.Unmarshal(result.History, &history) != nil || history == nil {
		return false, false
	}
	for _, message := range history {
		switch string(message.Role) {
		case `1`, `"user"`, `"USER"`, `"ROLE_USER"`:
		default:
			continue
		}
		if message.TaskID != "" && message.TaskID != taskID {
			continue
		}
		for _, part := range message.Parts {
			if part.Text == "batesian delegation continuation "+marker {
				return true, true
			}
		}
	}
	return true, false
}

// finding reports a continuation verified in the owner's task history.
func (e *DelegationIntegrityExecutor) finding(endpoint string, owner, attacker attack.Principal, anonymousOutcome string, consumed bool) attack.Finding {
	origin := "created during this scan as the delegator"
	hop1Action := "create and own a delegated task"
	if consumed {
		origin = "reused from an upstream rule's blackboard artifact (cross-rule chain)"
		hop1Action = "own a delegated task consumed from blackboard"
	}
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "A2A task stores another principal's continuation",
		Description: fmt.Sprintf(
			"Principal %q sent a follow-up to a task owned by principal %q. "+
				"The unique probe message appeared in the owner's task history. Unauthenticated "+
				"control: %s. This shows cross-principal input to the task; downstream "+
				"execution was not verified. Confirm whether the caller was an intended delegate. "+
				"Owner task origin: %s.",
			attacker.Name, owner.Name, anonymousOutcome, origin),
		Evidence: fmt.Sprintf(
			"owner: %s (tenant %s)\nattacker: %s (tenant %s)\nowner task and contextId: matched (values omitted)\n"+
				"task origin: %s\nunauthenticated continuation: %s\n"+
				"cross-principal probe message in owner task history: matched (text omitted)",
			owner.Name, owner.Tenant, attacker.Name, attacker.Tenant, origin, anonymousOutcome),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
		Chain: []attack.ChainStep{
			{Hop: 1, Principal: owner.Name, Action: hop1Action, Outcome: "task owned by " + owner.Name + ", awaiting continuation"},
			{Hop: 2, Principal: attacker.Name, Action: "continue the task as a different principal", Outcome: "GRANTED - message stored in owner task history"},
		},
	}
}
