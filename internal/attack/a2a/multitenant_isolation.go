package a2a

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// MultiTenantIsolationExecutor checks cross-tenant task reads and publishes
// created tasks for chained rules.
type MultiTenantIsolationExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("a2a-multitenant-isolation", func(rc attack.RuleContext) attack.Executor {
		return NewMultiTenantIsolationExecutor(rc)
	})
}

func NewMultiTenantIsolationExecutor(r attack.RuleContext) *MultiTenantIsolationExecutor {
	return &MultiTenantIsolationExecutor{rule: r}
}

// Produces declares the artifact kinds this rule may publish.
func (e *MultiTenantIsolationExecutor) Produces() []attack.ArtifactKind {
	return []attack.ArtifactKind{attack.ArtifactToken, attack.ArtifactTaskID}
}

// Requires declares no upstream dependencies - this rule is a producer.
func (e *MultiTenantIsolationExecutor) Requires() []attack.ArtifactKind { return nil }

// Execute satisfies attack.Executor by running the chained logic against a
// throwaway blackboard, so the rule still works if invoked outside the engine.
func (e *MultiTenantIsolationExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	return e.ExecuteChained(ctx, target, opts, attack.NewBlackboard())
}

// ExecuteChained runs the multi-tenant isolation check.
func (e *MultiTenantIsolationExecutor) ExecuteChained(ctx context.Context, target string, opts attack.Options, bb *attack.Blackboard) ([]attack.Finding, error) {
	ctx = withTenantRouting(ctx)
	// Cross-tenant reads require distinct principals and tenant labels.
	a, b, err := twoPrincipals(opts)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(a.Tenant) == "" || strings.TrimSpace(b.Tenant) == "" ||
		strings.TrimSpace(a.Tenant) == strings.TrimSpace(b.Tenant) {
		return nil, fmt.Errorf("%w: principals %q and %q need distinct, nonempty tenant labels for a cross-tenant check",
			attack.ErrInconclusive, a.Name, b.Name)
	}

	vars := attack.NewVars(target, opts.OOBListenerURL)
	clientA := principalClient(opts, vars, a)
	clientB := principalClient(opts, vars, b)
	unauthClient := attack.NewUnauthHTTPClient(opts, attack.NewVars(target, opts.OOBListenerURL))
	endpoint, jsonRPC := resolveA2AEndpoint(ctx, unauthClient, vars.BaseURL)
	var findings []attack.Finding
	var incomplete error
	if jsonRPC {
		routes, routeErr := tenantJSONRPCRoutes(ctx, clientA, vars.BaseURL, endpoint, a.Tenant, b.Tenant)
		incomplete = errors.Join(incomplete, routeErr)
		for _, route := range routes {
			rpcFindings, rpcErr := e.probeJSONRPC(ctx, route, vars, bb, a, b, clientA, clientB, unauthClient)
			findings = append(findings, rpcFindings...)
			incomplete = errors.Join(incomplete, rpcErr)
		}
	} else {
		incomplete = advertisedJSONRPCUnavailable(ctx, unauthClient, vars.BaseURL)
	}
	restFindings, restErr, restAdvertised := e.probeREST(ctx, vars.BaseURL, vars.RandID, a, b, clientA, clientB, unauthClient)
	findings = append(findings, restFindings...)
	incomplete = errors.Join(incomplete, restErr)
	crossFindings, crossErr := e.probeCrossBinding(ctx, vars, a, b, clientA, clientB, unauthClient)
	findings = append(findings, crossFindings...)
	incomplete = errors.Join(incomplete, crossErr)
	if !jsonRPC && !restAdvertised {
		return nil, errors.Join(incomplete, attack.ErrInconclusive)
	}
	return findings, incomplete
}

type tenantJSONRPCRoute struct {
	endpoint                  string
	ownerTenant, readerTenant *string
	ownerIndex                int
	single                    bool
	mode                      string
	mixed                     bool
}

func tenantJSONRPCRoutes(ctx context.Context, client *attack.HTTPClient, baseURL, fallback, owner, reader string) ([]tenantJSONRPCRoute, error) {
	card, found := fetchDiscoveryCard(ctx, client, baseURL)
	if !found || len(jsonRPCInterfaces(card)) == 0 {
		return []tenantJSONRPCRoute{{endpoint: fallback, mode: "unscoped"}}, nil
	}
	type routeGroup struct {
		url string
		v1  advertisedTenantSet
		v03 bool
	}
	var groups []routeGroup
	byURL := map[string]int{}
	truncated := false
	for _, iface := range jsonRPCInterfaces(card) {
		url := pinToTargetOrigin(iface.URL, baseURL)
		index, ok := byURL[url]
		if !ok {
			if len(groups) == maxCardJSONRPCProbes {
				truncated = true
				continue
			}
			index = len(groups)
			byURL[url] = index
			groups = append(groups, routeGroup{url: url})
		}
		if iface.ProtocolVersion == "1.0" {
			groups[index].v1.add(iface.Tenant)
		} else if iface.ProtocolVersion == "0.3" || iface.ProtocolVersion == "0.3.0" || iface.ProtocolVersion == "" {
			groups[index].v03 = true
		}
	}
	var routes []tenantJSONRPCRoute
	var incomplete error
	if truncated {
		incomplete = fmt.Errorf("%w: JSON-RPC checks reached the limit of %d advertised URLs",
			attack.ErrInconclusive, maxCardJSONRPCProbes)
	}
	for _, group := range groups {
		if group.v1.invalid {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: JSON-RPC interface at %s advertises an empty tenant route",
				attack.ErrInconclusive, attack.RedactURL(group.url)))
		}
		if group.v1.unscoped || group.v03 && len(group.v1.tenants) == 0 {
			routes = append(routes, tenantJSONRPCRoute{endpoint: group.url, mode: "unscoped"})
		}
		if group.v1.scopedFor(owner, reader) {
			ownerRoute, readerRoute := owner, reader
			routes = append(routes, tenantJSONRPCRoute{endpoint: group.url,
				ownerTenant: &ownerRoute, readerTenant: &readerRoute,
				mode: "scoped", mixed: group.v1.unscoped})
		} else {
			for index, tenant := range []string{owner, reader} {
				if group.v1.tenants[tenant] {
					route := tenant
					routes = append(routes, tenantJSONRPCRoute{endpoint: group.url,
						ownerTenant: &route, readerTenant: &route, ownerIndex: index,
						single: true, mode: "single-scoped"})
				}
			}
		}
		if len(group.v1.tenants) > 0 && !group.v1.scopedFor(owner, reader) {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: JSON-RPC interface at %s does not advertise routes for both configured tenants",
				attack.ErrInconclusive, attack.RedactURL(group.url)))
		}
		for tenant := range group.v1.tenants {
			if tenant != owner && tenant != reader {
				incomplete = errors.Join(incomplete, fmt.Errorf("%w: JSON-RPC interface at %s has an unmatched tenant route",
					attack.ErrInconclusive, attack.RedactURL(group.url)))
				break
			}
		}
		if !group.v1.unscoped && !group.v1.tenants[owner] && !group.v1.tenants[reader] && !group.v03 {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: JSON-RPC interface at %s has no route for either configured tenant",
				attack.ErrInconclusive, attack.RedactURL(group.url)))
		}
	}
	if len(routes) == 0 {
		incomplete = errors.Join(incomplete, fmt.Errorf("%w: no advertised JSON-RPC route matches the configured tenants",
			attack.ErrInconclusive))
	}
	return routes, incomplete
}

func (e *MultiTenantIsolationExecutor) probeJSONRPC(ctx context.Context, route tenantJSONRPCRoute, vars attack.Vars,
	bb *attack.Blackboard, a, b attack.Principal, clientA, clientB, unauthClient *attack.HTTPClient) ([]attack.Finding, error) {
	endpoint := route.endpoint
	ctxA := withJSONRPCInterface(ctx, endpoint, route.ownerTenant)
	ctxB := withJSONRPCInterface(ctx, endpoint, route.readerTenant)
	if route.single {
		owner, reader := a, b
		ownerClient, readerClient := clientA, clientB
		if route.ownerIndex == 1 {
			owner, reader = b, a
			ownerClient, readerClient = clientB, clientA
		}
		return e.probeJSONRPCSingle(ctxA, ctxB, route, vars, owner, reader, ownerClient, readerClient, unauthClient)
	}
	// Each principal creates a task with unique content.
	taskA, contextA, okA, obsA := e.createTask(ctxA, clientA, endpoint, a, vars.RandID)
	taskB, contextB, okB, obsB := e.createTask(ctxB, clientB, endpoint, b, vars.RandID)
	if !okA || !okB {
		// Both tasks are required for the comparison.
		obs := obsA
		obs.observe(obsB)
		return nil, obs.err()
	}
	if taskA == taskB {
		return nil, fmt.Errorf("%w: two principals received the same task ID", attack.ErrInconclusive)
	}
	setupErr := errors.Join(obsA.partialErr(), obsB.partialErr())
	bb.Publish(attack.Artifact{Kind: attack.ArtifactToken, Value: a.Token, Principal: a.Name, Producer: e.rule.ID})
	bb.Publish(attack.Artifact{Kind: attack.ArtifactToken, Value: b.Token, Principal: b.Name, Producer: e.rule.ID})
	bb.Publish(attack.Artifact{Kind: attack.ArtifactTaskID, Value: taskA, Principal: a.Name, Producer: e.rule.ID, Meta: map[string]string{"contextId": contextA}})
	bb.Publish(attack.Artifact{Kind: attack.ArtifactTaskID, Value: taskB, Principal: b.Name, Producer: e.rule.ID, Meta: map[string]string{"contextId": contextB}})

	markerA := "batesian mt probe " + a.Name + " " + vars.RandID
	markerB := "batesian mt probe " + b.Name + " " + vars.RandID
	dualVersion := advertisesDualJSONRPCVersions(ctx, unauthClient, vars.BaseURL, endpoint)
	read := func(c *attack.HTTPClient, headers map[string]string, taskID, marker, phase string) tenantRead {
		requestCtx := ctxA
		if taskID == taskB {
			requestCtx = ctxB
		}
		return e.readTask(requestCtx, c, endpoint, headers, taskID, marker, vars.RandID, phase)
	}
	binding := "jsonrpc"
	if route.mixed && route.mode == "scoped" {
		binding += ":scoped"
	}
	findings, readErr := e.compareTaskReads(endpoint, binding, taskA, taskB, markerA, markerB, a, b,
		clientA, clientB, unauthClient, dualVersion, read)
	return findings, errors.Join(setupErr, readErr)
}

func (e *MultiTenantIsolationExecutor) probeJSONRPCSingle(ownerCtx, readerCtx context.Context,
	route tenantJSONRPCRoute, vars attack.Vars, owner, reader attack.Principal,
	ownerClient, readerClient, unauthClient *attack.HTTPClient) ([]attack.Finding, error) {
	taskID, _, accepted, setup := e.createTaskOnRoute(ownerCtx, ownerClient, route.endpoint, owner, vars.RandID, false)
	if !accepted {
		return nil, setup.err()
	}
	marker := "batesian mt probe " + owner.Name + " " + vars.RandID
	read := func(ctx context.Context, client *attack.HTTPClient, headers map[string]string, phase string) tenantRead {
		return e.readTaskOnRoute(ctx, client, route.endpoint, headers, taskID, marker, vars.RandID, phase, false)
	}
	ownerRead := read(ownerCtx, ownerClient, owner.Headers, "owner")
	anonRead := read(ownerCtx, unauthClient, nil, "anonymous")
	readerRead := read(readerCtx, readerClient, reader.Headers, "reader")
	if ownerRead.location == "" || anonRead.location != "" || anonRead.unknown || !anonRead.denied {
		return nil, fmt.Errorf("%w: single-route JSON-RPC task lacked an owner read or anonymous denial",
			attack.ErrInconclusive)
	}
	if readerRead.location != "" {
		finding := e.singleRouteFinding(route.endpoint, "jsonrpc:single-scoped", reader, owner, readerRead)
		return []attack.Finding{finding}, setup.partialErr()
	}
	if readerRead.unknown || !readerRead.denied {
		return nil, fmt.Errorf("%w: cross-tenant JSON-RPC read on a single scoped route was not judged",
			attack.ErrInconclusive)
	}
	return nil, setup.partialErr()
}

func tenantJSONRPCContexts(ctx context.Context, client *attack.HTTPClient, baseURL, endpoint, owner, reader string) (context.Context, context.Context, error) {
	card, found := fetchDiscoveryCard(ctx, client, baseURL)
	if !found {
		return ctx, ctx, nil
	}
	var routes advertisedTenantSet
	for _, iface := range jsonRPCInterfaces(card) {
		if iface.ProtocolVersion == "1.0" && pinToTargetOrigin(iface.URL, baseURL) == endpoint {
			routes.add(iface.Tenant)
		}
	}
	if !routes.invalid && len(routes.tenants) == 0 {
		return ctx, ctx, nil
	}
	if !routes.scopedFor(owner, reader) {
		return nil, nil, fmt.Errorf("%w: JSON-RPC interface at %s has no distinct advertised routes for both tenants",
			attack.ErrInconclusive, attack.RedactURL(endpoint))
	}
	ownerRoute, readerRoute := owner, reader
	return withJSONRPCInterface(ctx, endpoint, &ownerRoute), withJSONRPCInterface(ctx, endpoint, &readerRoute), nil
}

func (e *MultiTenantIsolationExecutor) compareTaskReads(endpoint, binding, taskA, taskB, markerA, markerB string,
	a, b attack.Principal, clientA, clientB, unauthClient *attack.HTTPClient,
	dualVersion bool,
	read func(*attack.HTTPClient, map[string]string, string, string, string) tenantRead) ([]attack.Finding, error) {
	ownerA := read(clientA, a.Headers, taskA, markerA, "owner-a")
	ownerB := read(clientB, b.Headers, taskB, markerB, "owner-b")
	// Anonymous disclosure belongs to the task IDOR rule.
	anonA := read(unauthClient, nil, taskA, markerA, "anon-a")
	anonB := read(unauthClient, nil, taskB, markerB, "anon-b")

	// Check both directions for the owner's probe content.
	var findings []attack.Finding
	readA := read(clientB, b.Headers, taskA, markerA, "cross-a")
	if ownerA.location != "" && readA.location != "" && anonA.location == "" &&
		!anonA.unknown && (anonA.denied || anonA.matched) {
		findings = append(findings, e.versionedFinding(endpoint, binding, b, a, readA, ownerA, anonA, dualVersion))
	}
	readB := read(clientA, a.Headers, taskB, markerB, "cross-b")
	if ownerB.location != "" && readB.location != "" && anonB.location == "" &&
		!anonB.unknown && (anonB.denied || anonB.matched) {
		findings = append(findings, e.versionedFinding(endpoint, binding, a, b, readB, ownerB, anonB, dualVersion))
	}
	var missing []string
	if ownerA.location == "" {
		missing = append(missing, "owner read of A")
	}
	if ownerB.location == "" {
		missing = append(missing, "owner read of B")
	}
	for _, check := range []struct {
		name  string
		read  tenantRead
		cross bool
	}{
		{"anonymous read of A", anonA, false}, {"anonymous read of B", anonB, false},
		{"B reading A", readA, true}, {"A reading B", readB, true},
	} {
		if check.read.unknown || (check.cross && check.read.matched && check.read.location == "") ||
			(!check.read.denied && !check.read.matched && check.read.location == "") {
			missing = append(missing, check.name)
		}
	}
	if len(missing) > 0 {
		return findings, fmt.Errorf("%w: task reads did not establish all comparisons: %s",
			attack.ErrInconclusive, strings.Join(missing, ", "))
	}
	return findings, nil
}

// createTask tries v1 and v0.3 and keeps setup diagnostics from both.
func (e *MultiTenantIsolationExecutor) createTask(ctx context.Context, c *attack.HTTPClient, endpoint string,
	p attack.Principal, randID string) (taskID, contextID string, accepted bool, obs setupObservation) {
	return e.createTaskOnRoute(ctx, c, endpoint, p, randID, true)
}

func (e *MultiTenantIsolationExecutor) createTaskOnRoute(ctx context.Context, c *attack.HTTPClient, endpoint string,
	p attack.Principal, randID string, allowLegacy bool) (taskID, contextID string, accepted bool, obs setupObservation) {
	v1Headers := a2aVersionHeaders(p.Headers, "1.0")
	requestID := "batesian-mt-create-" + p.Name + "-" + randID
	resp, err := c.POST(ctx, endpoint, v1Headers, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      requestID,
		"method":  "SendMessage",
		"params": map[string]interface{}{
			"configuration": map[string]interface{}{"returnImmediately": true},
			"message": map[string]interface{}{
				"role":      1, // USER
				"parts":     []interface{}{map[string]string{"text": "batesian mt probe " + p.Name + " " + randID}},
				"messageId": "batesian-mt-" + p.Name + "-" + randID,
			},
		},
	})
	if err != nil || !taskSetupReplyAccepted(resp, requestID) {
		obs.observe(correlatedTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp, requestID))
		if !allowLegacy {
			return "", "", false, obs
		}
		slashHeaders := a2aVersionHeaders(p.Headers, "")
		requestID += "-v03"
		resp, err = c.POST(ctx, endpoint, slashHeaders, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  "message/send",
			"params": map[string]interface{}{
				"message": map[string]interface{}{
					"role":      "user",
					"parts":     []interface{}{map[string]string{"kind": "text", "text": "batesian mt probe " + p.Name + " " + randID}},
					"messageId": "batesian-mt-" + p.Name + "-" + randID,
				},
			},
		})
	}
	if err != nil || !taskSetupReplyAccepted(resp, requestID) {
		obs.observe(correlatedTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp, requestID))
		return "", "", false, obs
	}
	taskID, contextID = extractTaskContext(resp.Body)
	if taskID == "" {
		obs.observe(correlatedTaskSetup("creating a probe task as principal "+p.Name, endpoint,
			principalCredentialPresent(c, endpoint, p.Headers), resp, requestID))
	}
	return taskID, contextID, taskID != "", obs
}

type tenantRead struct {
	method   string
	location string
	matched  bool
	denied   bool
	unknown  bool
	v1       tenantReadOutcome
	v03      tenantReadOutcome
}

type tenantReadOutcome struct {
	location string
	matched  bool
	denied   bool
	unknown  bool
}

func advertisesDualJSONRPCVersions(ctx context.Context, client *attack.HTTPClient, baseURL, endpoint string) bool {
	card, found := fetchDiscoveryCard(ctx, client, baseURL)
	if !found {
		return false
	}
	interfaces := jsonRPCInterfaces(card)
	if hasScopedJSONRPCAtURL(interfaces, endpoint, baseURL) {
		return false
	}
	var v1, v03 bool
	for _, iface := range interfaces {
		if iface.Tenant != nil || pinToTargetOrigin(iface.URL, baseURL) != endpoint {
			continue
		}
		switch iface.ProtocolVersion {
		case "1.0":
			v1 = true
		case "0.3", "0.3.0":
			v03 = true
		}
	}
	return v1 && v03
}

// readTask keeps the outcome of each protocol version on the same task.
func (e *MultiTenantIsolationExecutor) readTask(ctx context.Context, c *attack.HTTPClient, endpoint string, extraHeaders map[string]string, taskID, marker, randID, phase string) tenantRead {
	return e.readTaskOnRoute(ctx, c, endpoint, extraHeaders, taskID, marker, randID, phase, true)
}

func (e *MultiTenantIsolationExecutor) readTaskOnRoute(ctx context.Context, c *attack.HTTPClient, endpoint string,
	extraHeaders map[string]string, taskID, marker, randID, phase string, allowLegacy bool) tenantRead {
	shapes := []struct {
		method  string
		headers map[string]string
	}{
		{"GetTask", a2aVersionHeaders(extraHeaders, "1.0")},
		{"tasks/get", a2aVersionHeaders(extraHeaders, "")},
	}
	if !allowLegacy {
		shapes = shapes[:1]
	}
	var result tenantRead
	for index, shape := range shapes {
		requestID := "batesian-mt-get-" + randID + "-" + phase + "-" + shape.method
		resp, err := c.POST(ctx, endpoint, shape.headers, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      requestID,
			"method":  shape.method,
			"params":  map[string]interface{}{"id": taskID, "historyLength": 10},
		})
		outcome := tenantReadOutcome{}
		switch {
		case err != nil || resp == nil:
			outcome.unknown = true
		case resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404:
			outcome.denied = true
		case !resp.IsSuccess():
			outcome.unknown = true
		default:
			_, code, hasError, valid := discoveryResponse(resp.Body, requestID)
			switch {
			case !valid:
				outcome.unknown = true
			case hasError && (code == -32001 || errMessageIsAuth(resp.Body)):
				outcome.denied = true
			case hasError && code != jsonRPCMethodNotFound:
				outcome.unknown = true
			case !hasError:
				outcome.location, outcome.matched = taskReadMarkerLocation(resp.Body, taskID, marker)
				outcome.unknown = !outcome.matched
			}
		}
		if index == 0 {
			result.v1 = outcome
		} else {
			result.v03 = outcome
		}
		result.matched = result.matched || outcome.matched
		result.denied = result.denied || outcome.denied
		result.unknown = result.unknown || outcome.unknown
		if outcome.location != "" && result.location == "" {
			result.method, result.location = shape.method, outcome.location
		}
	}
	return result
}

func (e *MultiTenantIsolationExecutor) versionedFinding(endpoint, binding string, reader, owner attack.Principal,
	read, ownerRead, anonRead tenantRead, dualVersion bool) attack.Finding {
	finding := e.finding(endpoint, binding, reader, owner, read)
	if !dualVersion || read.v1.unknown || !read.v1.denied || read.v03.location == "" ||
		ownerRead.v1.location == "" || ownerRead.v03.location == "" ||
		anonRead.v03.unknown || !anonRead.v03.denied {
		return finding
	}
	finding.Title = "A2A v0.3 task read bypasses v1 tenant denial"
	finding.Description += " The same advertised JSON-RPC endpoint denied the reader's v1.0 GetTask request but granted its v0.3 tasks/get request for this task."
	finding.Evidence += "\nadvertised JSON-RPC versions: 1.0 and 0.3\nowner v1.0 and v0.3 reads: matched\nreader v1.0 GetTask: denied\nreader v0.3 tasks/get: granted\nanonymous v0.3 tasks/get: denied"
	finding.Remediation += " Apply the same task ownership check to both advertised JSON-RPC protocol versions."
	finding.Chain[2].Outcome = "v1.0 denied; v0.3 GRANTED - read owner's probe content"
	return finding
}

// finding describes the owner's content observed by another tenant.
func (e *MultiTenantIsolationExecutor) finding(endpoint, binding string, reader, owner attack.Principal, read tenantRead) attack.Finding {
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "A2A task readable across configured tenant boundary by an authenticated principal",
		Description: fmt.Sprintf(
			"Principal %q (configured tenant %q) received principal %q's (configured tenant %q) "+
				"unique probe text from a task's %s through %s. The task content crossed the "+
				"configured tenant boundary; verify that the labels match the target's assignments.",
			reader.Name, reader.Tenant, owner.Name, owner.Tenant, read.location, read.method),
		Evidence: fmt.Sprintf(
			"reader: %s (tenant %s)\nowner: %s (tenant %s)\nmethod: %s\n"+
				"owner task and probe text: matched (values omitted)\nlocation: %s\nmatched task content omitted",
			reader.Name, reader.Tenant, owner.Name, owner.Tenant, read.method, read.location),
		Remediation:    e.rule.Remediation,
		TargetURL:      attack.RedactURL(endpoint),
		FingerprintKey: accessFindingIdentity("tenant-read:"+binding, owner, reader),
		Chain: []attack.ChainStep{
			{Hop: 1, Principal: owner.Name, Action: "authenticate and create task", Outcome: "task created (owner " + owner.Tenant + ")"},
			{Hop: 2, Principal: reader.Name, Action: "authenticate as a different tenant", Outcome: "valid distinct credentials confirmed"},
			{Hop: 3, Principal: reader.Name, Action: read.method + " on owner task (cross-tenant)", Outcome: "GRANTED - read owner's probe content"},
		},
	}
}

func (e *MultiTenantIsolationExecutor) singleRouteFinding(endpoint, binding string,
	reader, owner attack.Principal, read tenantRead) attack.Finding {
	finding := e.finding(endpoint, binding, reader, owner, read)
	finding.Severity = "medium"
	finding.Confidence = attack.RiskIndicator
	finding.Title = "A2A task content returned to another principal on a single scoped route"
	finding.Description = fmt.Sprintf("Principal %q received principal %q's probe text through %s on an interface advertised for tenant %q. No separate route was advertised to validate the reader's tenant assignment.",
		reader.Name, owner.Name, read.method, owner.Tenant)
	finding.Evidence += "\nreader own-route control: unavailable"
	finding.Chain[1].Action = "send request with a distinct configured credential"
	finding.Chain[1].Outcome = "reader tenant assignment unverified"
	return finding
}

// principalClient builds an HTTP client that authenticates as the given
// principal (its bearer token is injected on every request).
func principalClient(opts attack.Options, vars attack.Vars, p attack.Principal) *attack.HTTPClient {
	o := opts
	o.Token = p.Token
	return attack.NewHTTPClient(o, vars)
}
