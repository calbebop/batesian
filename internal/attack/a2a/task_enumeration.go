package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/calbebop/batesian/internal/attack"
	endpointpkg "github.com/calbebop/batesian/internal/endpoint"
)

// TaskEnumerationExecutor checks whether ListTasks exposes one principal's task to
// another. This covers authenticated enumeration, unlike the anonymous REST probe.
type TaskEnumerationExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("a2a-task-enumeration", func(rc attack.RuleContext) attack.Executor {
		return NewTaskEnumerationExecutor(rc)
	})
}

func NewTaskEnumerationExecutor(r attack.RuleContext) *TaskEnumerationExecutor {
	return &TaskEnumerationExecutor{rule: r}
}

func (e *TaskEnumerationExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	ctx = withTenantRouting(ctx)
	a, b, err := twoPrincipals(opts)
	if err != nil {
		return nil, err
	}

	vars := attack.NewVars(target, opts.OOBListenerURL)
	endpoint, ok := resolveA2AEndpoint(ctx, attack.NewUnauthHTTPClient(opts, vars), vars.BaseURL)
	clientA := principalClient(opts, vars, a)
	clientB := principalClient(opts, vars, b)
	unauthClient := attack.NewUnauthHTTPClient(opts, attack.NewVars(target, opts.OOBListenerURL))
	restInterfaces := resolveHTTPJSONInterfaces(ctx, clientA, vars.BaseURL)
	var incomplete error
	if !ok {
		incomplete = advertisedJSONRPCUnavailable(ctx, unauthClient, vars.BaseURL)
	}
	if !ok && len(restInterfaces) == 0 {
		if incomplete != nil {
			return nil, incomplete
		}
		return nil, attack.ErrInconclusive
	}

	if ok {
		findings, err := e.probeJSONRPC(ctx, endpoint, vars.RandID, a, b, clientA, clientB, unauthClient)
		if len(findings) != 0 {
			return findings, err
		}
		incomplete = err
	}
	for _, iface := range restInterfaces {
		base := iface.base
		ctx := withHTTPJSONInterface(ctx, iface)
		baseTested := false
		for _, route := range []struct{ send, list, version string }{
			{"/message:send", "/tasks", "1.0"},
			{"/v1/message:send", "/v1/tasks", "0.3.0"},
		} {
			sendURL := endpointpkg.AppendPath(base, route.send)
			listURL := endpointpkg.AppendPath(base, route.list)
			findings, err, tested := e.probeREST(ctx, sendURL, listURL, route.version, vars.RandID,
				a, b, clientA, clientB, unauthClient)
			if len(findings) != 0 {
				return findings, errors.Join(incomplete, err)
			}
			baseTested = baseTested || tested
			incomplete = errors.Join(incomplete, err)
		}
		if !baseTested && incomplete == nil {
			incomplete = fmt.Errorf("%w: advertised HTTP+JSON interface at %s did not create a task to test",
				attack.ErrInconclusive, base)
		}
	}
	return nil, incomplete
}

func (e *TaskEnumerationExecutor) probeJSONRPC(ctx context.Context, endpoint, randID string,
	a, b attack.Principal, clientA, clientB, unauthClient *attack.HTTPClient) ([]attack.Finding, error) {
	var incomplete error
	firstTaskID := ""
	for _, direction := range []struct {
		owner, reader             attack.Principal
		ownerClient, readerClient *attack.HTTPClient
	}{
		{a, b, clientA, clientB},
		{b, a, clientB, clientA},
	} {
		probeID := randID + "-" + direction.owner.Name
		taskID, obs := e.createTask(ctx, direction.ownerClient, endpoint, direction.owner, probeID)
		if taskID == "" {
			incomplete = errors.Join(incomplete, obs.err())
			continue
		}
		if firstTaskID == taskID {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: both principals received the same JSON-RPC task ID",
				attack.ErrInconclusive))
			continue
		}
		firstTaskID = taskID
		list := func(c *attack.HTTPClient, headers map[string]string, phase string) taskListing {
			return listJSONRPCTasks(ctx, c, endpoint, headers, probeID, taskID, phase, true)
		}
		findings, err := e.probeListing(endpoint, taskID, direction.owner, direction.reader,
			direction.ownerClient, direction.readerClient, unauthClient, list)
		incomplete = errors.Join(incomplete, obs.partialErr(), err)
		if len(findings) != 0 {
			return findings, incomplete
		}
	}
	return nil, incomplete
}

func (e *TaskEnumerationExecutor) probeREST(ctx context.Context, sendURL, listURL, version, randID string,
	a, b attack.Principal, clientA, clientB, unauthClient *attack.HTTPClient) ([]attack.Finding, error, bool) {
	var incomplete error
	tested := false
	firstTaskID := ""
	for _, direction := range []struct {
		owner, reader             attack.Principal
		ownerClient, readerClient *attack.HTTPClient
	}{
		{a, b, clientA, clientB},
		{b, a, clientB, clientA},
	} {
		headers := restVersionHeaders(version, direction.owner.Headers)
		if version == "1.0" {
			headers["Content-Type"] = "application/a2a+json"
		}
		messageID := randID + "-" + version + "-" + direction.owner.Name
		resp, err := direction.ownerClient.POST(ctx, sendURL, headers, restTaskSendRequest(messageID, "ping", version))
		if err != nil || resp == nil {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: REST task creation at %s did not answer",
				attack.ErrInconclusive, sendURL))
			continue
		}
		if resp.StatusCode == 404 {
			continue
		}
		taskID := ""
		if resp.IsSuccess() && resp.IsJSON() && !isJSONRPCError(resp.Body) {
			taskID = restTaskID(resp.Body)
		}
		if taskID == "" {
			incomplete = errors.Join(incomplete, classifyTaskSetup("creating a REST probe task as principal "+direction.owner.Name,
				sendURL, principalCredentialPresent(direction.ownerClient, sendURL, direction.owner.Headers), resp).err())
			continue
		}
		if firstTaskID == taskID {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: both principals received the same REST task ID",
				attack.ErrInconclusive))
			continue
		}
		firstTaskID = taskID
		tested = true
		list := func(c *attack.HTTPClient, principalHeaders map[string]string, _ string) taskListing {
			ids, outcome := e.listRESTTasks(ctx, c, listURL, restVersionHeaders(version, principalHeaders), taskID)
			return taskListing{ids: ids, outcome: outcome}
		}
		findings, err := e.probeListing(listURL, taskID, direction.owner, direction.reader,
			direction.ownerClient, direction.readerClient, unauthClient, list)
		incomplete = errors.Join(incomplete, err)
		if len(findings) != 0 {
			return findings, incomplete, tested
		}
	}
	return nil, incomplete, tested
}

func restVersionHeaders(version string, extra map[string]string) map[string]string {
	if version == "1.0" {
		return a2aVersionHeaders(extra, version)
	}
	return a2aVersionHeaders(extra, "")
}

func (e *TaskEnumerationExecutor) probeListing(endpoint, taskID string, a, b attack.Principal,
	clientA, clientB, unauthClient *attack.HTTPClient,
	list func(*attack.HTTPClient, map[string]string, string) taskListing) ([]attack.Finding, error) {

	partial := false
	finish := func(findings []attack.Finding, err error) ([]attack.Finding, error) {
		if partial {
			err = errors.Join(err, fmt.Errorf("%w: an earlier ListTasks reply was unjudged", attack.ErrInconclusive))
		}
		return findings, err
	}
	ownList := list(clientA, a.Headers, "owner")
	partial = partial || ownList.partial
	switch ownList.outcome {
	case listAbsent:
		return finish(nil, nil)
	case listRefused:
		return finish(nil, fmt.Errorf("%w: ListTasks at %s was refused for the task's own owner (%s), "+
			"so whether the listing is scoped to the caller could not be established",
			attack.ErrInconclusive, endpoint, a.Name))
	case listIncomplete:
		return finish(nil, fmt.Errorf("%w: ListTasks at %s could not complete the owner's listing",
			attack.ErrInconclusive, endpoint))
	}
	if !containsTaskID(ownList.ids, taskID) {
		// The owner cannot see their own task, so this listing does not enumerate what
		// the rule assumes it enumerates and B seeing nothing would prove nothing.
		return finish(nil, fmt.Errorf("%w: ListTasks at %s did not return principal %s's own task, "+
			"so the listing does not enumerate the tasks this rule compares against",
			attack.ErrInconclusive, endpoint, a.Name))
	}

	anonList := list(unauthClient, nil, "anonymous")
	partial = partial || anonList.partial
	if anonList.outcome == listIncomplete {
		return finish(nil, fmt.Errorf("%w: anonymous ListTasks at %s could not complete its listing",
			attack.ErrInconclusive, endpoint))
	}
	if anonList.outcome == listOK && containsTaskID(anonList.ids, taskID) {
		return finish(nil, nil)
	}

	otherList := list(clientB, b.Headers, "other")
	partial = partial || otherList.partial
	if otherList.outcome == listIncomplete {
		return finish(nil, fmt.Errorf("%w: ListTasks at %s could not complete principal %s's listing",
			attack.ErrInconclusive, endpoint, b.Name))
	}
	if otherList.outcome != listOK {
		// B cannot list at all, which is one legitimate way to scope the surface.
		return finish(nil, nil)
	}
	if !containsTaskID(otherList.ids, taskID) {
		return finish(nil, nil)
	}

	return finish([]attack.Finding{e.finding(endpoint, a, b, len(otherList.ids))}, nil)
}

// listOutcome distinguishes complete, absent, refused, and incomplete listings.
type listOutcome int

const (
	listOK listOutcome = iota
	// listAbsent means the listing method or path is not implemented.
	listAbsent
	// listRefused is an explicit authorization refusal.
	listRefused
	// listIncomplete means a listing started but could not be exhausted.
	listIncomplete
)

const maxTaskListPages = 10

type taskListing struct {
	ids     []string
	outcome listOutcome
	partial bool
}

// listJSONRPCTasks walks bounded pages until the task is found or the list ends.
func listJSONRPCTasks(ctx context.Context, c *attack.HTTPClient, endpoint string,
	extraHeaders map[string]string, randID, wantedID, phase string, legacyFallback bool) taskListing {
	budget := defaultTaskListBudget()
	return listJSONRPCTasksBudget(ctx, c, endpoint, extraHeaders, randID, wantedID, phase, legacyFallback, &budget)
}

func listJSONRPCTasksBudget(ctx context.Context, c *attack.HTTPClient, endpoint string,
	extraHeaders map[string]string, randID, wantedID, phase string, legacyFallback bool, budget *taskListBudget) taskListing {
	type attempt struct {
		method  string
		headers map[string]string
	}
	attempts := []attempt{
		{"ListTasks", a2aVersionHeaders(extraHeaders, "1.0")},
	}
	if legacyFallback {
		attempts = append(attempts, attempt{"tasks/list", a2aVersionHeaders(extraHeaders, "")})
	}

	absentEverywhere := true
	partial := false
	for _, at := range attempts {
		next := ""
		seen := map[string]bool{}
		var ids []string
		for page := 0; page < maxTaskListPages; page++ {
			if budget.remainingBytes() <= 0 || budget.usedItems >= budget.maxItems {
				return taskListing{outcome: listIncomplete}
			}
			params := map[string]interface{}{"pageSize": 100, "historyLength": 0}
			if next != "" {
				params["pageToken"] = next
			}
			requestID := fmt.Sprintf("batesian-enum-%s-%s-%s-%d", randID, phase, at.method, page)
			resp, err := c.POSTLimited(ctx, endpoint, at.headers, map[string]interface{}{
				"jsonrpc": "2.0", "id": requestID, "method": at.method, "params": params,
			}, budget.remainingBytes())
			if err != nil || resp == nil {
				return taskListing{outcome: listIncomplete}
			}
			if !budget.addBody(len(resp.Body)) {
				return taskListing{outcome: listIncomplete}
			}
			if page == 0 && (resp.StatusCode == 404 || resp.StatusCode == 405) && !json.Valid(resp.Body) {
				break
			}
			result, code, hasError, valid := discoveryResponse(resp.Body, requestID)
			if !resp.IsSuccess() || !valid || hasError {
				if page > 0 {
					return taskListing{outcome: listIncomplete}
				}
				if resp.IsSuccess() && valid && hasError && code == jsonRPCMethodNotFound {
					break
				}
				absentEverywhere = false
				authError := resp.IsSuccess() && valid && hasError && errMessageIsAuth(resp.Body)
				if resp.StatusCode != 401 && resp.StatusCode != 403 && !authError {
					partial = true
				}
				break
			}
			pageIDs, token, ok := parseTaskListPage(result)
			if !ok {
				return taskListing{outcome: listIncomplete}
			}
			if !budget.addItems(len(pageIDs)) {
				return taskListing{outcome: listIncomplete}
			}
			ids = append(ids, pageIDs...)
			if containsTaskID(pageIDs, wantedID) || token == "" {
				return taskListing{ids: ids, outcome: listOK, partial: partial}
			}
			if seen[token] {
				return taskListing{outcome: listIncomplete}
			}
			seen[token] = true
			next = token
		}
		if next != "" {
			return taskListing{outcome: listIncomplete}
		}
	}
	if partial {
		return taskListing{outcome: listIncomplete}
	}
	if absentEverywhere {
		return taskListing{outcome: listAbsent}
	}
	return taskListing{outcome: listRefused}
}

func (e *TaskEnumerationExecutor) listRESTTasks(ctx context.Context, c *attack.HTTPClient, endpoint string,
	headers map[string]string, wantedID string) ([]string, listOutcome) {
	budget := defaultTaskListBudget()
	return e.listRESTTasksBudget(ctx, c, endpoint, headers, wantedID, &budget)
}

func (e *TaskEnumerationExecutor) listRESTTasksBudget(ctx context.Context, c *attack.HTTPClient, endpoint string,
	headers map[string]string, wantedID string, budget *taskListBudget) ([]string, listOutcome) {
	base, err := url.Parse(endpoint)
	if err != nil {
		return nil, listIncomplete
	}
	next := ""
	seen := map[string]bool{}
	var ids []string
	for page := 0; page < maxTaskListPages; page++ {
		if budget.remainingBytes() <= 0 || budget.usedItems >= budget.maxItems {
			return nil, listIncomplete
		}
		u := *base
		query := u.Query()
		query.Set("pageSize", "100")
		query.Set("historyLength", "0")
		if next != "" {
			query.Set("pageToken", next)
		}
		u.RawQuery = query.Encode()
		resp, err := c.GETLimited(ctx, u.String(), headers, budget.remainingBytes())
		if err != nil || resp == nil {
			return nil, listIncomplete
		}
		if !budget.addBody(len(resp.Body)) {
			return nil, listIncomplete
		}
		if !resp.IsSuccess() {
			if page == 0 && resp.StatusCode == 404 {
				return nil, listAbsent
			}
			if page == 0 && isA2AAuthRejection(resp) {
				return nil, listRefused
			}
			return nil, listIncomplete
		}
		pageIDs, token, valid := parseRESTTaskListPage(resp.Body)
		if !valid {
			return nil, listIncomplete
		}
		if !budget.addItems(len(pageIDs)) {
			return nil, listIncomplete
		}
		ids = append(ids, pageIDs...)
		if containsTaskID(pageIDs, wantedID) || token == "" {
			return ids, listOK
		}
		if seen[token] {
			return nil, listIncomplete
		}
		seen[token] = true
		next = token
	}
	return nil, listIncomplete
}

func parseTaskListPage(raw json.RawMessage) ([]string, string, bool) {
	var page struct {
		Tasks []struct {
			ID     string `json:"id"`
			TaskID string `json:"taskId"`
		} `json:"tasks"`
		NextPageToken *string `json:"nextPageToken"`
	}
	if json.Unmarshal(raw, &page) != nil || page.Tasks == nil || page.NextPageToken == nil {
		return nil, "", false
	}
	ids := make([]string, 0, len(page.Tasks))
	for _, task := range page.Tasks {
		id := task.ID
		if id == "" {
			id = task.TaskID
		}
		if id == "" {
			return nil, "", false
		}
		ids = append(ids, id)
	}
	return ids, *page.NextPageToken, true
}

// createTask establishes a task owned by p, trying the v1.0 method name then the v0.3
// one. The observation is returned so a caller that got no task can say why rather
// than reporting a scoped listing it never tested.
func (e *TaskEnumerationExecutor) createTask(ctx context.Context, c *attack.HTTPClient, endpoint string,
	p attack.Principal, randID string) (taskID string, obs setupObservation) {
	requestID := "batesian-enum-create-" + p.Name + "-" + randID
	resp, err := c.POST(ctx, endpoint, a2aVersionHeaders(p.Headers, "1.0"), map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  "SendMessage",
		"params": map[string]interface{}{
			"configuration": map[string]interface{}{"returnImmediately": true},
			"message": map[string]interface{}{
				"role":      1, // ROLE_USER
				"parts":     []interface{}{map[string]string{"text": "batesian enumeration probe " + randID}},
				"messageId": "batesian-enum-" + p.Name + "-" + randID,
			},
		},
	})
	if err != nil || !taskSetupReplyAccepted(resp, requestID) {
		obs.observe(correlatedTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp, requestID))
		requestID += "-v03"
		resp, err = c.POST(ctx, endpoint, a2aVersionHeaders(p.Headers, ""), map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  "message/send",
			"params": map[string]interface{}{
				"message": map[string]interface{}{
					"role":      "user",
					"parts":     []interface{}{map[string]string{"kind": "text", "text": "batesian enumeration probe " + randID}},
					"messageId": "batesian-enum-" + p.Name + "-" + randID,
				},
			},
		})
	}
	if err != nil || !taskSetupReplyAccepted(resp, requestID) {
		obs.observe(correlatedTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp, requestID))
		return "", obs
	}
	taskID, _ = extractTaskContext(resp.Body)
	if taskID == "" {
		obs.observe(correlatedTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp, requestID))
	}
	return taskID, obs
}

func (e *TaskEnumerationExecutor) finding(endpoint string, a, b attack.Principal, returnedCount int) attack.Finding {
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "medium",
		Confidence: attack.RiskIndicator,
		Title:      "A2A ListTasks returned a task created with another credential",
		Description: fmt.Sprintf(
			"ListTasks at %s returned a task created with principal %s's credential to principal %s. "+
				"The anonymous listing did not return it. This may expose task identifiers across an "+
				"intended authorization boundary, but different credentials alone do not establish "+
				"different task visibility. Check whether %s is authorized to see this task under the "+
				"agent's access policy.", endpoint, a.Name, b.Name, b.Name),
		Evidence: fmt.Sprintf(
			"endpoint: %s\ntask creator: %s (configured tenant %s)\nlisting principal: %s (configured tenant %s)\n"+
				"owner task: matched in listing\ntask IDs returned to %s: %d (values omitted)\n"+
				"unauthenticated ListTasks: did not return the task\n"+
				"authorization policy for the two principals: not verified",
			endpoint, a.Name, a.Tenant, b.Name, b.Tenant, b.Name, returnedCount),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
}
