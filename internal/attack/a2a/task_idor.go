package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
)

// TaskIDORExecutor checks whether anonymous callers can read or list a task
// created by an authenticated owner.
type TaskIDORExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("a2a-task-idor", func(rc attack.RuleContext) attack.Executor { return NewTaskIDORExecutor(rc) })
}

func NewTaskIDORExecutor(r attack.RuleContext) *TaskIDORExecutor {
	return &TaskIDORExecutor{rule: r}
}

func (e *TaskIDORExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	ctx = withTenantRouting(ctx)
	vars := attack.NewVars(target, opts.OOBListenerURL)
	card, found := fetchDiscoveryCard(ctx, attack.NewHTTPClient(opts, vars), vars.BaseURL)
	if found {
		rpcCount := 0
		seenRPC := map[string]bool{}
		for _, iface := range jsonRPCInterfaces(card) {
			pinned := pinToTargetOrigin(iface.URL, vars.BaseURL)
			key := pinned
			if iface.Tenant != nil {
				key += "\x00" + *iface.Tenant
			}
			if seenRPC[key] {
				continue
			}
			seenRPC[key] = true
			rpcCount++
			if rpcCount > maxCardJSONRPCProbes {
				break
			}
			opts.BindingState.Record(attack.BindingOutcome{
				Binding: "JSONRPC", Endpoint: pinned,
				Interface: rpcCount,
				Status:    attack.BindingNotAttempted, Reason: "advertised interface was not selected",
			})
		}
		if rpcCount > maxCardJSONRPCProbes {
			opts.BindingState.Record(attack.BindingOutcome{
				Binding: "JSONRPC (additional interfaces)", Endpoint: vars.BaseURL,
				Status: attack.BindingNotAttempted, Reason: "advertised interface count exceeds scan limit",
			})
		}
		restInterfaces := cardHTTPJSONInterfaces(card, vars.BaseURL, maxCardHTTPJSONInterfaces+1)
		for i, iface := range restInterfaces {
			if i == maxCardHTTPJSONInterfaces {
				break
			}
			if opts.Token == "" {
				opts.BindingState.Record(attack.BindingOutcome{
					Binding: taskRESTBinding(iface.version), Endpoint: iface.base,
					Interface: i + 1,
					Status:    attack.BindingNotAttempted, Reason: "owner credential required",
				})
			}
		}
		if len(restInterfaces) > maxCardHTTPJSONInterfaces {
			opts.BindingState.Record(attack.BindingOutcome{
				Binding: "HTTP+JSON (additional interfaces)", Endpoint: vars.BaseURL,
				Status: attack.BindingNotAttempted, Reason: "advertised interface count exceeds scan limit",
			})
		}
	}
	findings, jsonErr := e.probeJSONRPC(ctx, target, opts, !found || len(jsonRPCInterfaces(card)) != 0)
	restFindings, restErr, tested := e.probeRESTTaskReads(ctx, target, opts)
	if tested && errors.Is(jsonErr, attack.ErrInconclusive) {
		if found && len(jsonRPCInterfaces(card)) == 0 {
			jsonErr = nil
		}
	}
	return append(findings, restFindings...), errors.Join(jsonErr, restErr)
}

func (e *TaskIDORExecutor) probeJSONRPC(ctx context.Context, target string, opts attack.Options,
	recordBinding bool) (findings []attack.Finding, resultErr error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	endpoint, ok := resolveA2AEndpoint(ctx, attack.NewUnauthHTTPClient(opts, vars), vars.BaseURL)
	if endpoint != "" && recordBinding {
		defer func() {
			outcome := attack.BindingOutcome{Binding: "JSONRPC", Endpoint: endpoint}
			if resultErr != nil {
				outcome.Status = attack.BindingInconclusive
				outcome.Reason = resultErr.Error()
			} else {
				outcome.Status = attack.BindingTested
			}
			opts.BindingState.Record(outcome)
		}()
	}

	authedClient := attack.NewHTTPClient(opts, vars)
	// Keep the anonymous client's state separate from the owner's.
	anonVars := attack.NewVars(target, opts.OOBListenerURL)
	unauthClient := attack.NewUnauthHTTPClient(opts, anonVars)

	type createProbe struct {
		response     *attack.Response
		acceptedWire int
		deniedWire   [2]bool
		setup        setupObservation
	}
	// Try v1.0, then v0.3. Keep the per-wire auth result for the owner check.
	sendCreate := func(c *attack.HTTPClient, randID string) createProbe {
		var probe createProbe
		v1Headers := map[string]string{"A2A-Version": "1.0"}
		requestID := "batesian-create-" + randID
		accepted := func(resp *attack.Response) bool {
			if resp == nil || !resp.IsSuccess() {
				return false
			}
			_, _, hasError, valid := discoveryResponse(resp.Body, requestID)
			return valid && !hasError
		}
		denied := func(resp *attack.Response) bool {
			if resp == nil || resp.StatusCode == 408 || resp.StatusCode == 429 || resp.StatusCode >= 500 {
				return false
			}
			if resp.StatusCode == 401 || resp.StatusCode == 403 {
				return true
			}
			_, _, hasError, valid := discoveryResponse(resp.Body, requestID)
			return valid && hasError && attack.AuthFlavoredMessage(jsonRPCErrorMessage(resp.Body))
		}
		observeFailure := func(resp *attack.Response, err error) {
			if err != nil {
				resp = nil
			}
			if resp != nil && (resp.StatusCode == 429 || resp.StatusCode >= 500) {
				probe.setup.observe(setupObservation{setupOtherRefusal,
					fmt.Sprintf("task creation at %s returned HTTP %d", endpoint, resp.StatusCode)})
				return
			}
			probe.setup.observe(correlatedTaskSetup("creating a probe task", endpoint,
				c.PresentsCredential(endpoint), resp, requestID))
		}
		resp, err := c.POST(ctx, endpoint, v1Headers, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  "SendMessage",
			"params": map[string]interface{}{
				"configuration": map[string]interface{}{"returnImmediately": true},
				"message": map[string]interface{}{
					"role":      1, // USER
					"parts":     []interface{}{map[string]string{"text": "batesian idor probe " + randID}},
					"messageId": "batesian-" + randID,
				},
			},
		})
		probe.response = resp
		if err == nil && accepted(resp) {
			probe.acceptedWire = 1
			return probe
		}
		probe.deniedWire[0] = err == nil && denied(resp)
		observeFailure(resp, err)
		requestID += "-v03"
		resp, err = c.POST(ctx, endpoint, nil, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  "message/send",
			"params": map[string]interface{}{
				"message": map[string]interface{}{
					"role":      "user",
					"parts":     []interface{}{map[string]string{"kind": "text", "text": "batesian idor probe " + randID}},
					"messageId": "batesian-" + randID,
				},
			},
		})
		probe.response = resp
		if err == nil && accepted(resp) {
			probe.acceptedWire = 2
			return probe
		}
		probe.deniedWire[1] = err == nil && denied(resp)
		observeFailure(resp, err)
		return probe
	}

	// Create an owner task to compare against anonymous responses.
	owner := sendCreate(authedClient, vars.RandID)
	if owner.acceptedWire == 0 {
		list := e.probeTaskList(ctx, unauthClient, authedClient, vars, "", "", false)
		if list.unverified {
			return nil, list.inconclusive("no authenticated owner task was created to establish task-list disclosure")
		}
		if !ok && !list.reached {
			return nil, attack.ErrInconclusive
		}
		return nil, owner.setup.err()
	}
	taskID, _ := extractTaskContext(owner.response.Body)
	if taskID == "" {
		list := e.probeTaskList(ctx, unauthClient, authedClient, vars, "", "", false)
		if list.unverified {
			return nil, list.inconclusive("no authenticated owner task ID was returned to establish task-list disclosure")
		}
		if !ok && !list.reached {
			return nil, attack.ErrInconclusive
		}
		return nil, classifyTaskSetup("creating a probe task as the owner", endpoint,
			authedClient.PresentsCredential(endpoint), owner.response).err()
	}

	// Prove that the owner task's create method rejects anonymous callers.
	anon := sendCreate(unauthClient, anonVars.RandID)
	ownerProtected := authedClient.PresentsCredential(endpoint) && anon.acceptedWire == 0 &&
		anon.deniedWire[owner.acceptedWire-1]
	anonTaskID := ""
	if anon.acceptedWire != 0 {
		anonTaskID, _ = extractTaskContext(anon.response.Body)
	}
	partial := errors.Join(owner.setup.partialErr(), anon.setup.partialErr())

	// Try both task-read method names before judging a redacted response.
	marker := "batesian idor probe " + vars.RandID
	getParams := map[string]interface{}{"id": taskID, "historyLength": 10}
	type readProbe struct {
		response *attack.Response
		method   string
		location string
		matched  bool
		denied   bool
		unknown  bool
	}
	readTask := func(method string, headers map[string]string) readProbe {
		probe := readProbe{method: method}
		requestID := "batesian-get-" + vars.RandID + "-" + method
		resp, err := unauthClient.POST(ctx, endpoint, headers, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  method,
			"params":  getParams,
		})
		if err != nil || resp == nil {
			probe.unknown = true
			return probe
		}
		probe.response = resp
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404 {
			probe.denied = true
			return probe
		}
		if !resp.IsSuccess() {
			probe.unknown = true
			return probe
		}
		result, code, hasError, valid := discoveryResponse(resp.Body, requestID)
		if !valid {
			probe.unknown = true
			return probe
		}
		if hasError {
			if code == -32001 || errMessageIsAuth(resp.Body) {
				probe.denied = true
			} else if code != jsonRPCMethodNotFound {
				probe.unknown = true
			}
			return probe
		}
		if strings.TrimSpace(string(result)) == "null" {
			probe.denied = true
			return probe
		}
		probe.location, probe.matched = taskReadMarkerLocation(resp.Body, taskID, marker)
		if probe.location == "" {
			if !probe.matched && redactedTaskStub(result, taskID, marker) {
				probe.denied = true
			} else {
				probe.unknown = true
			}
		}
		return probe
	}
	read := readTask("GetTask", map[string]string{"A2A-Version": "1.0"})
	if read.location == "" {
		legacy := readTask("tasks/get", nil)
		if legacy.location != "" {
			legacy.unknown = legacy.unknown || (read.unknown && !read.matched)
			read = legacy
		} else {
			read.matched = read.matched || legacy.matched
			read.denied = read.denied || legacy.denied
			read.unknown = read.unknown || legacy.unknown
		}
	}
	if read.location != "" && read.unknown {
		partial = errors.Join(partial, fmt.Errorf("%w: an earlier anonymous task read was unjudged before fallback returned task content",
			attack.ErrInconclusive))
	}
	if ownerProtected && read.location != "" {
		findings = append(findings, attack.Finding{
			RuleID:     e.rule.ID,
			RuleName:   e.rule.Name,
			Severity:   "medium",
			Confidence: attack.RiskIndicator,
			Title:      "A2A task content visible without owner credentials",
			Description: fmt.Sprintf(
				"An anonymous %s request returned the owner's unique probe text from a task's %s, despite the same task-creation method rejecting anonymous callers. The observation alone does not establish whether the task is private.", read.method, read.location),
			Evidence: fmt.Sprintf("owner task: matched\nprobe text: matched\nlocation: %s\nanonymous %s: HTTP %d\nmatched task content omitted",
				read.location, read.method, read.response.StatusCode),
			Remediation: e.rule.Remediation,
			TargetURL:   endpoint,
			Access:      &attack.AccessObservation{Operation: attack.A2ATasksGet, Caller: "anonymous", Owner: "default"},
		})
	}

	rpcListFound := false
	if ownerProtected {
		rpcFindings, rpcErr := e.probeAnonymousRPCList(ctx, unauthClient, endpoint, vars.RandID, taskID)
		findings = append(findings, rpcFindings...)
		partial = errors.Join(partial, rpcErr)
		rpcListFound = len(rpcFindings) != 0
	}
	if !rpcListFound {
		list := e.probeTaskList(ctx, unauthClient, authedClient, vars, taskID, anonTaskID, ownerProtected)
		findings = append(findings, list.findings...)
		if list.unverified {
			return findings, errors.Join(partial, list.inconclusive("ownership of the listed tasks could not be established"))
		}
	}
	if ownerProtected && (read.unknown || !read.denied) && read.location == "" {
		return findings, errors.Join(partial, fmt.Errorf("%w: the anonymous task read did not establish a denial of the owner task",
			attack.ErrInconclusive))
	}
	if !ownerProtected {
		switch {
		case !authedClient.PresentsCredential(endpoint):
			return findings, errors.Join(partial, fmt.Errorf("%w: the owner request presented no credential at %s",
				attack.ErrInconclusive, endpoint))
		case anon.acceptedWire == 0 && !anon.deniedWire[owner.acceptedWire-1]:
			return findings, errors.Join(partial, fmt.Errorf("%w: anonymous task creation did not establish an auth rejection on the owner's send method",
				attack.ErrInconclusive))
		case anon.acceptedWire != 0 && anonTaskID == "":
			return findings, errors.Join(partial, fmt.Errorf("%w: anonymous send returned no task ID, so open task creation could not be established",
				attack.ErrInconclusive))
		}
	}
	return findings, partial
}

func (e *TaskIDORExecutor) probeAnonymousRPCList(ctx context.Context, client *attack.HTTPClient,
	endpoint, randID, ownerTaskID string) ([]attack.Finding, error) {
	listing := listJSONRPCTasks(ctx, client, endpoint, nil, randID, ownerTaskID, "anonymous-idor", false)
	if listing.outcome == listIncomplete || listing.partial {
		return nil, fmt.Errorf("%w: anonymous ListTasks at %s could not be judged", attack.ErrInconclusive, endpoint)
	}
	if listing.outcome != listOK || !containsTaskID(listing.ids, ownerTaskID) {
		return nil, nil
	}
	return []attack.Finding{{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "medium",
		Confidence: attack.RiskIndicator,
		Title:      "A2A ListTasks exposes an authenticated owner's task to anonymous callers",
		Description: fmt.Sprintf(
			"Anonymous JSON-RPC ListTasks at %s returned a task created with the owner's credential. "+
				"The server rejected anonymous task creation, but public task visibility may still be intentional.", endpoint),
		Evidence: fmt.Sprintf("endpoint: %s\nowner task: matched in anonymous listing (ID omitted)\nanonymous SendMessage: rejected\n"+
			"anonymous ListTasks: returned owner task ID\nauthorization policy: not verified", endpoint),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
		Access:      &attack.AccessObservation{Operation: attack.A2ATasksList, Caller: "anonymous", Owner: "default"},
	}}, nil
}

func redactedTaskStub(result json.RawMessage, taskID, marker string) bool {
	var task struct {
		ID        *string           `json:"id"`
		TaskID    *string           `json:"taskId"`
		ContextID *string           `json:"contextId"`
		History   []json.RawMessage `json:"history"`
		Artifacts []json.RawMessage `json:"artifacts"`
	}
	if json.Unmarshal(result, &task) != nil || (task.ID == nil && task.TaskID == nil) ||
		strings.Contains(string(result), taskID) || strings.Contains(string(result), marker) {
		return false
	}
	return (task.ID == nil || *task.ID == "") &&
		(task.TaskID == nil || *task.TaskID == "") &&
		(task.ContextID == nil || *task.ContextID == "") &&
		len(task.History) == 0 && len(task.Artifacts) == 0
}

// taskReadMarkerLocation checks content within the requested Task, not response metadata.
func taskReadMarkerLocation(body []byte, taskID, marker string) (string, bool) {
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(body, &envelope) != nil || len(envelope.Result) == 0 {
		return "", false
	}
	return taskMarkerLocation(envelope.Result, taskID, marker)
}

func taskMarkerLocation(body []byte, taskID, marker string) (string, bool) {
	taskBody, id, _ := validatedTaskResult(body)
	if id != taskID {
		return "", false
	}
	type content struct {
		Parts   json.RawMessage `json:"parts"`
		Content json.RawMessage `json:"content"`
	}
	type task struct {
		History   []content       `json:"history"`
		Artifacts []content       `json:"artifacts"`
		Status    json.RawMessage `json:"status"`
	}
	var result task
	if json.Unmarshal(taskBody, &result) != nil {
		return "", false
	}
	hasMarker := func(item content) bool {
		return strings.Contains(storedText(item.Parts), marker) || strings.Contains(storedText(item.Content), marker)
	}
	for _, message := range result.History {
		if hasMarker(message) {
			return "history", true
		}
	}
	for _, artifact := range result.Artifacts {
		if hasMarker(artifact) {
			return "artifact", true
		}
	}
	var status struct {
		Message content `json:"message"`
	}
	if json.Unmarshal(result.Status, &status) == nil && hasMarker(status.Message) {
		return "status message", true
	}
	return "", true
}

type taskListProbe struct {
	findings   []attack.Finding
	reached    bool
	unverified bool
	reason     string
}

func (p taskListProbe) inconclusive(fallback string) error {
	if p.reason != "" {
		return fmt.Errorf("%w: %s", attack.ErrInconclusive, p.reason)
	}
	return fmt.Errorf("%w: %s", attack.ErrInconclusive, fallback)
}

// probeTaskList compares an anonymous REST listing with the owner task ID.
func (e *TaskIDORExecutor) probeTaskList(ctx context.Context, unauthClient, cardClient *attack.HTTPClient,
	vars attack.Vars, ownerTaskID, anonTaskID string, ownerProtected bool) taskListProbe {
	// Resolve advertised REST interfaces with owner credentials; list anonymously.
	interfaces := resolveHTTPJSONInterfaces(ctx, cardClient, vars.BaseURL)
	if !slices.ContainsFunc(interfaces, func(iface httpJSONInterface) bool { return iface.base == vars.BaseURL }) {
		interfaces = append(interfaces, httpJSONInterface{base: vars.BaseURL})
	}
	type listEndpoint struct {
		url     string
		headers map[string]string
		iface   httpJSONInterface
	}
	var listEndpoints []listEndpoint
	var probe taskListProbe
	for _, iface := range interfaces {
		if sharedHTTPJSONTenants(interfaces, iface.base) {
			probe.unverified = true
			probe.reason = "anonymous REST task listing was not tested because the shared HTTP+JSON URL advertises multiple tenant routes"
			continue
		}
		listEndpoints = append(listEndpoints,
			listEndpoint{url: endpoint.AppendPath(iface.base, "/v1/tasks"), iface: iface},
			listEndpoint{url: endpoint.AppendPath(iface.base, "/tasks"), headers: map[string]string{"A2A-Version": "1.0"}, iface: iface},
		)
	}
	for _, le := range listEndpoints {
		ctx := withHTTPJSONInterface(ctx, le.iface)
		next := ""
		seen := map[string]bool{}
		budget := defaultTaskListBudget()
		for page := 0; page < maxTaskListPages; page++ {
			if budget.remainingBytes() <= 0 || budget.usedItems >= budget.maxItems {
				probe.unverified = true
				break
			}
			pageURL := le.url
			if next != "" {
				u, err := url.Parse(le.url)
				if err != nil {
					probe.unverified = true
					break
				}
				query := u.Query()
				query.Set("pageToken", next)
				u.RawQuery = query.Encode()
				pageURL = u.String()
			}
			listResp, err := unauthClient.GETLimited(ctx, pageURL, le.headers, budget.remainingBytes())
			if err != nil || listResp == nil {
				probe.unverified = true
				break
			}
			if !budget.addBody(len(listResp.Body)) {
				probe.unverified = true
				break
			}
			if listResp.StatusCode != 404 {
				probe.reached = true
			}
			if !listResp.IsSuccess() {
				if page > 0 || (listResp.StatusCode != 401 && listResp.StatusCode != 403 &&
					listResp.StatusCode != 404 && listResp.StatusCode != 405) {
					probe.unverified = true
				}
				break
			}
			if isJSONRPCError(listResp.Body) {
				code, hasError := jsonRPCErrorCode(listResp.Body)
				if !hasError || code != jsonRPCMethodNotFound {
					probe.unverified = true
				}
				break
			}
			ids, token, valid := parseRESTTaskListPage(listResp.Body)
			if !valid {
				probe.unverified = true
				break
			}
			if !budget.addItems(len(ids)) {
				probe.unverified = true
				break
			}
			if containsTaskID(ids, ownerTaskID) {
				if !ownerProtected {
					probe.unverified = true
				} else {
					probe.findings = []attack.Finding{{
						RuleID:     e.rule.ID,
						RuleName:   e.rule.Name,
						Severity:   "medium",
						Confidence: attack.RiskIndicator,
						Title:      "A2A task list includes an authenticated owner's task for an anonymous caller",
						Description: fmt.Sprintf(
							"GET %s returned a task created with the owner's credential to an anonymous caller. The server rejected anonymous task creation; public task visibility may still be intentional.", le.url),
						Evidence: fmt.Sprintf("HTTP %d from %s\npage: %d\nanonymous list: owner task matched; task IDs, page token, and list content omitted",
							listResp.StatusCode, le.url, page+1),
						Remediation: e.rule.Remediation,
						TargetURL:   le.url,
						Access:      &attack.AccessObservation{Operation: attack.A2ATasksList, Caller: "anonymous", Owner: "default"},
					}}
					return probe
				}
			}
			for _, id := range ids {
				if id != ownerTaskID && id != anonTaskID {
					probe.unverified = true
				}
			}
			if token == "" {
				break
			}
			if seen[token] || page == maxTaskListPages-1 {
				probe.unverified = true
				break
			}
			seen[token] = true
			next = token
		}
	}
	return probe
}
