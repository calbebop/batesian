package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
)

// TaskCursorReplayExecutor checks whether a private ListTasks page can be replayed by another principal.
type TaskCursorReplayExecutor struct{ rule attack.RuleContext }

func NewTaskCursorReplayExecutor(rc attack.RuleContext) *TaskCursorReplayExecutor {
	return &TaskCursorReplayExecutor{rule: rc}
}

func init() {
	attack.Register("a2a-task-cursor-replay", func(rc attack.RuleContext) attack.Executor {
		return NewTaskCursorReplayExecutor(rc)
	})
}

type cursorWire struct {
	endpoint string
	version  string
	rest     bool
}

func (w cursorWire) binding() string {
	if w.rest {
		return "http+json:" + w.version
	}
	return "jsonrpc:" + w.version
}

func (e *TaskCursorReplayExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	ctx = withTenantRouting(ctx)
	a, b, err := twoPrincipals(opts)
	if err != nil {
		return nil, err
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	ownerClient := principalClient(opts, vars, a)
	readerClient := principalClient(opts, vars, b)
	anonClient := attack.NewUnauthHTTPClient(opts, attack.NewVars(target, opts.OOBListenerURL))
	var findings []attack.Finding
	var incomplete error
	endpointURL, rpcOK := resolveA2AEndpoint(ctx, anonClient, vars.BaseURL)
	if !rpcOK {
		endpointURL, rpcOK = resolveA2AEndpoint(ctx, ownerClient, vars.BaseURL)
	}
	if rpcOK {
		for _, direction := range []struct {
			owner, reader             attack.Principal
			ownerClient, readerClient *attack.HTTPClient
		}{
			{a, b, ownerClient, readerClient},
			{b, a, readerClient, ownerClient},
		} {
			ownerCtx, readerCtx, routeErr := tenantJSONRPCContexts(ctx, direction.ownerClient,
				vars.BaseURL, endpointURL, direction.owner.Tenant, direction.reader.Tenant)
			if routeErr != nil {
				incomplete = errors.Join(incomplete, routeErr)
				continue
			}
			f, probeErr := e.probe(ownerCtx, readerCtx, cursorWire{endpoint: endpointURL, version: "1.0"},
				direction.owner, direction.reader, direction.ownerClient, direction.readerClient, anonClient, vars.RandID)
			findings = append(findings, f...)
			incomplete = errors.Join(incomplete, probeErr)
		}
	}
	interfaces := resolveHTTPJSONInterfaces(ctx, ownerClient, vars.BaseURL)
	for _, iface := range interfaces {
		if iface.version != "1.0" {
			continue
		}
		for _, direction := range []struct {
			owner, reader             attack.Principal
			ownerClient, readerClient *attack.HTTPClient
		}{
			{a, b, ownerClient, readerClient},
			{b, a, readerClient, ownerClient},
		} {
			ownerCtx, readerCtx, routeErr := cursorRESTContexts(ctx, interfaces, iface, direction.owner, direction.reader)
			if routeErr != nil {
				incomplete = errors.Join(incomplete, routeErr)
				continue
			}
			w := cursorWire{endpoint: endpoint.AppendPath(iface.base, "/tasks"), version: "1.0", rest: true}
			f, probeErr := e.probe(ownerCtx, readerCtx, w, direction.owner, direction.reader,
				direction.ownerClient, direction.readerClient, anonClient, vars.RandID)
			findings = append(findings, f...)
			incomplete = errors.Join(incomplete, probeErr)
		}
	}
	if !rpcOK && len(interfaces) == 0 {
		return nil, fmt.Errorf("%w: no A2A JSON-RPC or advertised HTTP+JSON interface", attack.ErrInconclusive)
	}
	return findings, incomplete
}

func cursorRESTContexts(ctx context.Context, interfaces []httpJSONInterface, iface httpJSONInterface,
	owner, reader attack.Principal) (context.Context, context.Context, error) {
	if iface.tenant == nil && !sharedHTTPJSONTenants(interfaces, iface.base) {
		return withHTTPJSONInterface(ctx, iface), withHTTPJSONInterface(ctx, iface), nil
	}
	if iface.tenant == nil || *iface.tenant != owner.Tenant {
		return nil, nil, nil
	}
	for _, other := range interfaces {
		if other.base == iface.base && other.version == iface.version &&
			other.tenant != nil && *other.tenant == reader.Tenant {
			return withHTTPJSONInterface(ctx, iface), withHTTPJSONInterface(ctx, other), nil
		}
	}
	return nil, nil, fmt.Errorf("%w: HTTP+JSON interface at %s lacks both principal routes",
		attack.ErrInconclusive, attack.RedactURL(iface.base))
}

type cursorPage struct {
	tasks []json.RawMessage
	next  string
}

type cursorPageResult struct {
	page   cursorPage
	absent bool
	denied bool
	valid  bool
}

func parseCursorPage(raw []byte) (cursorPage, bool) {
	var data struct {
		Tasks         *[]json.RawMessage `json:"tasks"`
		NextPageToken *string            `json:"nextPageToken"`
	}
	if json.Unmarshal(raw, &data) != nil || data.Tasks == nil || data.NextPageToken == nil || len(*data.Tasks) > 1 {
		return cursorPage{}, false
	}
	for _, task := range *data.Tasks {
		if _, id, _ := validatedTaskResult(task); id == "" {
			return cursorPage{}, false
		}
	}
	return cursorPage{tasks: *data.Tasks, next: *data.NextPageToken}, true
}

func (w cursorWire) list(ctx context.Context, c *attack.HTTPClient, p attack.Principal, token, requestID string) cursorPageResult {
	budget := defaultListBudget()
	return w.listBudget(ctx, c, p, token, requestID, &budget)
}

func (w cursorWire) listBudget(ctx context.Context, c *attack.HTTPClient, p attack.Principal,
	token, requestID string, budget *listBudget) cursorPageResult {
	if budget.remainingBytes() <= 0 {
		return cursorPageResult{}
	}
	if w.rest {
		u, err := url.Parse(w.endpoint)
		if err != nil {
			return cursorPageResult{}
		}
		q := u.Query()
		q.Set("pageSize", "1")
		q.Set("historyLength", "10")
		q.Set("includeArtifacts", "true")
		if token != "" {
			q.Set("pageToken", token)
		}
		u.RawQuery = q.Encode()
		resp, err := c.GETLimited(ctx, u.String(), restVersionHeaders(w.version, p.Headers), budget.remainingBytes())
		if err != nil || resp == nil {
			return cursorPageResult{}
		}
		if !budget.addBody(len(resp.Body)) {
			return cursorPageResult{}
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			return cursorPageResult{absent: true}
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return cursorPageResult{denied: true}
		}
		if !resp.IsSuccess() {
			return cursorPageResult{}
		}
		page, valid := parseCursorPage(resp.Body)
		return cursorPageResult{page: page, valid: valid}
	}
	resp, err := c.POSTLimited(ctx, w.endpoint, a2aVersionHeaders(p.Headers, w.version), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": "ListTasks",
		"params": func() map[string]interface{} {
			params := map[string]interface{}{"pageSize": 1, "historyLength": 10, "includeArtifacts": true}
			if token != "" {
				params["pageToken"] = token
			}
			return params
		}(),
	}, budget.remainingBytes())
	if err != nil || resp == nil {
		return cursorPageResult{}
	}
	if !budget.addBody(len(resp.Body)) {
		return cursorPageResult{}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return cursorPageResult{denied: true}
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return cursorPageResult{absent: true}
	}
	if !resp.IsSuccess() {
		return cursorPageResult{}
	}
	result, code, hasError, valid := discoveryResponse(resp.Body, requestID)
	if valid && hasError {
		return cursorPageResult{absent: code == jsonRPCMethodNotFound, denied: errMessageIsAuth(resp.Body)}
	}
	if !valid || hasError {
		return cursorPageResult{}
	}
	page, valid := parseCursorPage(result)
	return cursorPageResult{page: page, valid: valid}
}

func (w cursorWire) create(ctx context.Context, c *attack.HTTPClient, p attack.Principal, marker, requestID string) string {
	if w.rest {
		sendURL := strings.TrimSuffix(w.endpoint, "/tasks") + "/message:send"
		headers := restVersionHeaders(w.version, p.Headers)
		headers["Content-Type"] = "application/a2a+json"
		resp, err := c.POSTLimited(ctx, sendURL, headers, restTaskSendRequest(requestID, marker, w.version), listMaxBytes)
		if err != nil {
			return ""
		}
		return restPushTaskID(resp)
	}
	resp, err := c.POSTLimited(ctx, w.endpoint, a2aVersionHeaders(p.Headers, w.version), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": "SendMessage",
		"params": map[string]interface{}{
			"configuration": map[string]interface{}{"returnImmediately": true},
			"message": map[string]interface{}{
				"role": 1, "parts": []interface{}{map[string]string{"text": marker}},
				"messageId": requestID,
			},
		},
	}, listMaxBytes)
	if err != nil || !taskSetupReplyAccepted(resp, requestID) {
		return ""
	}
	id, _ := extractTaskContext(resp.Body)
	return id
}

type cursorRead int

const (
	cursorReadUnknown cursorRead = iota
	cursorReadDenied
	cursorReadMarked
)

func (w cursorWire) read(ctx context.Context, c *attack.HTTPClient, p attack.Principal, taskID, marker, requestID string) cursorRead {
	if w.rest {
		u, err := url.Parse(endpoint.AppendPath(w.endpoint, "/"+url.PathEscape(taskID)))
		if err != nil {
			return cursorReadUnknown
		}
		q := u.Query()
		q.Set("historyLength", "10")
		u.RawQuery = q.Encode()
		resp, err := c.GETLimited(ctx, u.String(), restVersionHeaders(w.version, p.Headers), listMaxBytes)
		if err != nil || resp == nil {
			return cursorReadUnknown
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404 {
			return cursorReadDenied
		}
		if !resp.IsSuccess() || !resp.IsJSON() {
			return cursorReadUnknown
		}
		if location, _ := taskMarkerLocation(resp.Body, taskID, marker); location != "" {
			return cursorReadMarked
		}
		return cursorReadUnknown
	}
	resp, err := c.POSTLimited(ctx, w.endpoint, a2aVersionHeaders(p.Headers, w.version), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": "GetTask",
		"params": map[string]interface{}{"id": taskID, "historyLength": 10},
	}, listMaxBytes)
	if err != nil || resp == nil {
		return cursorReadUnknown
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404 {
		return cursorReadDenied
	}
	if !resp.IsSuccess() {
		return cursorReadUnknown
	}
	result, code, hasError, valid := discoveryResponse(resp.Body, requestID)
	if !valid {
		return cursorReadUnknown
	}
	if hasError {
		if code == -32001 || errMessageIsAuth(resp.Body) {
			return cursorReadDenied
		}
		return cursorReadUnknown
	}
	if location, _ := taskMarkerLocation(result, taskID, marker); location != "" {
		return cursorReadMarked
	}
	return cursorReadUnknown
}

type cursorWalk struct {
	found     bool
	ambiguous bool
	pages     int
	page      int
	preceding string
	complete  bool
	absent    bool
	denied    bool
}

func (w cursorWire) walk(ctx context.Context, c *attack.HTTPClient, p attack.Principal, taskID, marker, startToken, phase string) cursorWalk {
	budget := defaultListBudget()
	return w.walkBudget(ctx, c, p, taskID, marker, startToken, phase, &budget)
}

func (w cursorWire) walkBudget(ctx context.Context, c *attack.HTTPClient, p attack.Principal,
	taskID, marker, startToken, phase string, budget *listBudget) cursorWalk {
	next := startToken
	seen := map[string]bool{}
	if next != "" {
		seen[next] = true
	}
	var result cursorWalk
	for page := 1; page <= maxTaskListPages; page++ {
		current := w.listBudget(ctx, c, p, next, fmt.Sprintf("batesian-cursor-%s-%d", phase, page), budget)
		if current.absent || current.denied {
			result.absent, result.denied = current.absent, current.denied
			return result
		}
		if !current.valid {
			return result
		}
		result.pages++
		for _, task := range current.page.tasks {
			if location, _ := taskMarkerLocation(task, taskID, marker); location != "" {
				if result.found {
					result.ambiguous = true
				}
				result.found = true
				result.page = page
				result.preceding = next
			} else if _, id, _ := validatedTaskResult(task); id == taskID || strings.Contains(string(task), marker) {
				result.ambiguous = true
			}
		}
		if current.page.next == "" {
			result.complete = true
			return result
		}
		if seen[current.page.next] {
			return result
		}
		seen[current.page.next] = true
		next = current.page.next
	}
	return result
}

func (e *TaskCursorReplayExecutor) probe(ownerCtx, readerCtx context.Context, w cursorWire,
	owner, reader attack.Principal, ownerClient, readerClient, anonClient *attack.HTTPClient,
	randID string) ([]attack.Finding, error) {
	if ownerCtx == nil || readerCtx == nil {
		return nil, nil
	}
	preflight := w.list(ownerCtx, ownerClient, owner, "", "batesian-cursor-preflight-"+randID)
	if preflight.absent {
		return nil, nil
	}
	if !preflight.valid {
		return nil, fmt.Errorf("%w: %s owner ListTasks preflight could not be judged", attack.ErrInconclusive, w.binding())
	}
	marker := "batesian cursor probe " + randID + " " + owner.Name
	taskID := w.create(ownerCtx, ownerClient, owner, marker, "batesian-cursor-owner-"+randID+"-"+owner.Name)
	if taskID == "" {
		return nil, fmt.Errorf("%w: %s owner task was not created", attack.ErrInconclusive, w.binding())
	}
	decoyID := w.create(ownerCtx, ownerClient, owner, "batesian cursor decoy "+randID,
		"batesian-cursor-decoy-"+randID+"-"+owner.Name)
	if decoyID == "" || decoyID == taskID {
		return nil, fmt.Errorf("%w: %s could not establish two distinct owner tasks", attack.ErrInconclusive, w.binding())
	}
	if w.read(ownerCtx, ownerClient, owner, taskID, marker, "batesian-cursor-read-owner-"+randID) != cursorReadMarked ||
		w.read(readerCtx, readerClient, reader, taskID, marker, "batesian-cursor-read-reader-"+randID) != cursorReadDenied ||
		w.read(ownerCtx, anonClient, attack.Principal{}, taskID, marker, "batesian-cursor-read-anon-"+randID) != cursorReadDenied {
		return nil, fmt.Errorf("%w: %s private task read controls were not established", attack.ErrInconclusive, w.binding())
	}
	ownerWalk := w.walk(ownerCtx, ownerClient, owner, taskID, marker, "", "owner-"+randID)
	if !ownerWalk.complete || !ownerWalk.found || ownerWalk.ambiguous || ownerWalk.page < 2 || ownerWalk.preceding == "" {
		return nil, fmt.Errorf("%w: %s owner list did not expose the marked task on a later page", attack.ErrInconclusive, w.binding())
	}
	baseline := w.walk(readerCtx, readerClient, reader, taskID, marker, "", "baseline-"+randID)
	if !baseline.complete || baseline.found || baseline.ambiguous {
		return nil, fmt.Errorf("%w: %s reader baseline was incomplete or already contained the owner task", attack.ErrInconclusive, w.binding())
	}
	replayed := w.walk(readerCtx, readerClient, reader, taskID, marker, ownerWalk.preceding, "replay-"+randID)
	if replayed.denied && replayed.pages == 0 {
		return nil, nil
	}
	if !replayed.complete || replayed.ambiguous {
		return nil, fmt.Errorf("%w: %s cursor replay was incomplete", attack.ErrInconclusive, w.binding())
	}
	if !replayed.found {
		return nil, nil
	}
	return []attack.Finding{{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "A2A ListTasks cursor exposed another principal's private task",
		Description: fmt.Sprintf("%s ListTasks at %s returned a private task created by %s when %s replayed the owner's page token. The reader's normal listing omitted the task, and direct task reads denied both the reader and an anonymous caller.",
			w.binding(), attack.RedactURL(w.endpoint), owner.Name, reader.Name),
		Evidence: fmt.Sprintf("binding: %s\nowner: %s (tenant %s)\nreader: %s (tenant %s)\nowner marked task page: %d\nreader baseline: complete, task absent\nreader and anonymous GetTask: denied\nreplayed page: %d, exact task and private marker matched\ntask IDs, marker, and page token: omitted",
			w.binding(), owner.Name, owner.Tenant, reader.Name, reader.Tenant, ownerWalk.page, replayed.page),
		Remediation:    e.rule.Remediation,
		TargetURL:      w.endpoint,
		FingerprintKey: accessFindingIdentity("cursor:"+w.binding(), owner, reader),
		Access: &attack.AccessObservation{Operation: attack.A2ATasksList, Caller: reader.Name,
			CallerTenant: reader.Tenant, Owner: owner.Name, OwnerTenant: owner.Tenant},
	}}, nil
}
