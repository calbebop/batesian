package a2a

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
)

func (e *TaskIDORExecutor) probeRESTTaskReads(ctx context.Context, target string,
	opts attack.Options) ([]attack.Finding, error, bool) {
	if opts.Token == "" {
		return nil, nil, false
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	owner := attack.NewHTTPClient(opts, vars)
	anon := attack.NewUnauthHTTPClient(opts, attack.NewVars(target, opts.OOBListenerURL))
	interfaces := resolveHTTPJSONInterfaces(ctx, owner, vars.BaseURL)
	if len(interfaces) == 0 {
		return nil, nil, false
	}
	var incomplete error
	var allFindings []attack.Finding
	anyTested := false
	for i, iface := range interfaces {
		base := iface.base
		ctx := withHTTPJSONInterface(ctx, iface)
		baseTested := false
		var baseErr error
		for _, route := range []struct{ send, tasks, version string }{
			{"/message:send", "/tasks", "1.0"},
			{"/v1/message:send", "/v1/tasks", "0.3.0"},
		} {
			sendURL := endpoint.AppendPath(base, route.send)
			findings, err, tested := e.probeRESTTaskRead(ctx, owner, anon, sendURL,
				endpoint.AppendPath(base, route.tasks), route.version, vars.RandID)
			allFindings = append(allFindings, findings...)
			baseTested = baseTested || tested
			anyTested = anyTested || tested
			incomplete = errors.Join(incomplete, err)
			baseErr = errors.Join(baseErr, err)
		}
		if !baseTested && baseErr == nil {
			baseErr = fmt.Errorf("%w: advertised HTTP+JSON interface at %s did not yield a testable owner task",
				attack.ErrInconclusive, base)
			incomplete = errors.Join(incomplete, baseErr)
		}
		outcome := attack.BindingOutcome{Binding: taskRESTBinding(iface.version), Endpoint: base, Interface: i + 1}
		if baseErr != nil {
			outcome.Status = attack.BindingInconclusive
			outcome.Reason = baseErr.Error()
		} else {
			outcome.Status = attack.BindingTested
		}
		opts.BindingState.Record(outcome)
	}
	return allFindings, incomplete, anyTested
}

func taskRESTBinding(version string) string {
	switch version {
	case "1.0", "0.3.0":
		return "HTTP+JSON " + version
	default:
		return "HTTP+JSON"
	}
}

func (e *TaskIDORExecutor) probeRESTTaskRead(ctx context.Context, owner, anon *attack.HTTPClient,
	sendURL, tasksURL, version, randID string) ([]attack.Finding, error, bool) {
	marker := "batesian idor probe " + randID + "-" + version
	headers := restVersionHeaders(version, nil)
	sendHeaders := restVersionHeaders(version, nil)
	if version == "1.0" {
		sendHeaders["Content-Type"] = "application/a2a+json"
	}
	ownerResp, err := owner.POST(ctx, sendURL, sendHeaders,
		restTaskSendRequest(randID+"-owner-"+version, marker, version))
	if err != nil || ownerResp == nil {
		return nil, fmt.Errorf("%w: REST task creation at %s did not answer", attack.ErrInconclusive, sendURL), false
	}
	if ownerResp.StatusCode == 404 {
		return nil, nil, false
	}
	taskID := ""
	if ownerResp.IsSuccess() && ownerResp.IsJSON() && !isJSONRPCError(ownerResp.Body) {
		taskID = restTaskID(ownerResp.Body)
	}
	if taskID == "" {
		return nil, classifyTaskSetup("creating a REST probe task as the owner", sendURL,
			owner.PresentsCredential(sendURL), ownerResp).err(), false
	}
	if !owner.PresentsCredential(sendURL) {
		return nil, fmt.Errorf("%w: REST task creation at %s used no owner credential", attack.ErrInconclusive, sendURL), false
	}
	readURL := endpoint.AppendPath(tasksURL, "/"+url.PathEscape(taskID))
	u, err := url.Parse(readURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid REST task URL at %s", attack.ErrInconclusive, tasksURL), false
	}
	query := u.Query()
	query.Set("historyLength", "10")
	u.RawQuery = query.Encode()
	readURL = u.String()
	ownerRead, err := owner.GET(ctx, readURL, headers)
	if err != nil || ownerRead == nil || !ownerRead.IsSuccess() {
		return nil, fmt.Errorf("%w: the owner could not read the REST task at %s",
			attack.ErrInconclusive, tasksURL), false
	}
	if location, _ := taskMarkerLocation(ownerRead.Body, taskID, marker); location == "" {
		return nil, fmt.Errorf("%w: the owner read of the REST task omitted its probe content",
			attack.ErrInconclusive), false
	}
	anonResp, err := anon.POST(ctx, sendURL, sendHeaders,
		restTaskSendRequest(randID+"-anon-"+version, "batesian anonymous probe "+randID, version))
	if err != nil || anonResp == nil {
		return nil, fmt.Errorf("%w: anonymous REST task creation at %s did not answer",
			attack.ErrInconclusive, sendURL), false
	}
	if anonResp.IsSuccess() && anonResp.IsJSON() && !isJSONRPCError(anonResp.Body) &&
		restTaskID(anonResp.Body) != "" {
		return nil, nil, true
	}
	if !isA2AAuthRejection(anonResp) {
		return nil, fmt.Errorf("%w: anonymous REST task creation at %s did not establish an auth rejection",
			attack.ErrInconclusive, sendURL), false
	}
	read, err := anon.GET(ctx, readURL, headers)
	if err != nil || read == nil {
		return nil, fmt.Errorf("%w: anonymous REST task read at %s did not answer",
			attack.ErrInconclusive, tasksURL), true
	}
	if read.StatusCode == 401 || read.StatusCode == 403 || read.StatusCode == 404 {
		return nil, nil, true
	}
	if !read.IsSuccess() {
		return nil, fmt.Errorf("%w: anonymous REST task read at %s returned HTTP %d",
			attack.ErrInconclusive, tasksURL, read.StatusCode), true
	}
	if !read.IsJSON() || isJSONRPCError(read.Body) {
		return nil, fmt.Errorf("%w: anonymous REST task read at %s returned no task JSON",
			attack.ErrInconclusive, tasksURL), true
	}
	location, matched := taskMarkerLocation(read.Body, taskID, marker)
	if location == "" {
		if matched {
			return nil, fmt.Errorf("%w: anonymous REST task omitted its owner probe content",
				attack.ErrInconclusive), true
		}
		return nil, fmt.Errorf("%w: anonymous REST task read returned no matching task",
			attack.ErrInconclusive), true
	}
	return []attack.Finding{{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "medium",
		Confidence: attack.RiskIndicator,
		Title:      "A2A task content visible without owner credentials",
		Description: fmt.Sprintf("An anonymous REST task read returned the owner's unique probe text from a task's %s, "+
			"despite the same task-creation endpoint rejecting anonymous callers. The observation alone does not establish whether the task is private.", location),
		Evidence: fmt.Sprintf("owner task: matched\nprobe text: matched\nlocation: %s\nanonymous GET: HTTP %d\nmatched task content omitted",
			location, read.StatusCode),
		Remediation: e.rule.Remediation,
		TargetURL:   tasksURL,
		Access:      &attack.AccessObservation{Operation: attack.A2ATasksGet, Caller: "anonymous", Owner: "default"},
	}}, nil, true
}
