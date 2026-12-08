package a2a

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
)

func (e *MultiTenantIsolationExecutor) probeCrossBinding(ctx context.Context, vars attack.Vars,
	owner, reader attack.Principal, ownerClient, readerClient, anonClient *attack.HTTPClient) ([]attack.Finding, error) {
	card, found := fetchDiscoveryCard(ctx, ownerClient, vars.BaseURL)
	rpcInterfaces := jsonRPCInterfaces(card)
	if !found || len(rpcInterfaces) == 0 {
		return nil, nil
	}
	restInterfaces := resolveHTTPJSONInterfaces(ctx, ownerClient, vars.BaseURL)
	if len(restInterfaces) == 0 {
		return nil, nil
	}
	routes, truncated := crossBindingRoutes(rpcInterfaces, restInterfaces, vars.BaseURL, owner.Tenant, reader.Tenant)
	if len(routes) == 0 {
		return nil, fmt.Errorf("%w: advertised JSON-RPC and HTTP+JSON interfaces have no v1.0 pair with matching routes for both tenants",
			attack.ErrInconclusive)
	}
	var findings []attack.Finding
	var incomplete error
	if truncated {
		incomplete = fmt.Errorf("%w: cross-binding checks reached the limit of %d advertised interface pairs",
			attack.ErrInconclusive, maxCrossBindingPairs)
	}
	for index, route := range routes {
		reversed := route
		reversed.rpcOwner, reversed.rpcReader = route.rpcReader, route.rpcOwner
		reversed.restOwner, reversed.restReader = route.restReader, route.restOwner
		for orientation, attempt := range []struct {
			route                     crossBindingRoutePair
			owner, reader             attack.Principal
			ownerClient, readerClient *attack.HTTPClient
		}{
			{route, owner, reader, ownerClient, readerClient},
			{reversed, reader, owner, readerClient, ownerClient},
		} {
			pairFindings, pairErr := e.probeCrossBindingPair(ctx, vars, attempt.route, index, orientation,
				attempt.owner, attempt.reader, attempt.ownerClient, attempt.readerClient, anonClient)
			findings = append(findings, pairFindings...)
			incomplete = errors.Join(incomplete, pairErr)
		}
	}
	return findings, incomplete
}

func (e *MultiTenantIsolationExecutor) probeCrossBindingPair(ctx context.Context, vars attack.Vars,
	routes crossBindingRoutePair, pairIndex, orientation int, owner, reader attack.Principal,
	ownerClient, readerClient, anonClient *attack.HTTPClient) ([]attack.Finding, error) {
	rpcURL, restBase := routes.rpcURL, routes.restBase
	if !principalCredentialPresent(ownerClient, rpcURL, owner.Headers) ||
		!principalCredentialPresent(ownerClient, restBase, owner.Headers) ||
		!principalCredentialPresent(readerClient, rpcURL, reader.Headers) ||
		!principalCredentialPresent(readerClient, restBase, reader.Headers) {
		return nil, fmt.Errorf("%w: both principals need credentials on both advertised bindings", attack.ErrInconclusive)
	}

	pairID := fmt.Sprintf("%s-%d-%d", vars.RandID, pairIndex, orientation)
	ownerCtx := crossBindingContext(ctx, routes, routes.rpcOwner, routes.restOwner)
	readerCtx := crossBindingContext(ctx, routes, routes.rpcReader, routes.restReader)
	type readFunc func(context.Context, *attack.HTTPClient, attack.Principal, string, string, string) tenantRead
	rpcRead := func(callCtx context.Context, client *attack.HTTPClient, principal attack.Principal, taskID, marker, phase string) tenantRead {
		return readCrossRPC(callCtx, client, rpcURL, principal.Headers, taskID, marker, pairID+"-"+phase)
	}
	restRead := func(callCtx context.Context, client *attack.HTTPClient, principal attack.Principal, taskID, marker, _ string) tenantRead {
		return readCrossREST(callCtx, client, restBase, principal.Headers, taskID, marker)
	}
	var findings []attack.Finding
	var incomplete error
	for _, direction := range []struct {
		name, source, destination string
		create                    func(context.Context, *attack.HTTPClient, attack.Principal, string, string) (string, error)
		readSource, readDest      readFunc
	}{
		{"JSON-RPC to HTTP+JSON", rpcURL, restBase,
			func(callCtx context.Context, client *attack.HTTPClient, principal attack.Principal, marker, suffix string) (string, error) {
				return createCrossRPC(callCtx, client, rpcURL, principal, marker, pairID+suffix)
			}, rpcRead, restRead},
		{"HTTP+JSON to JSON-RPC", restBase, rpcURL,
			func(callCtx context.Context, client *attack.HTTPClient, principal attack.Principal, marker, suffix string) (string, error) {
				return createCrossREST(callCtx, client, restBase, principal, marker, pairID+suffix)
			}, restRead, rpcRead},
	} {
		marker := "batesian cross-binding " + direction.name + " " + pairID
		taskID, err := direction.create(ownerCtx, ownerClient, owner, marker, "-owner")
		if err != nil {
			incomplete = errors.Join(incomplete, err)
			continue
		}
		readerMarker := marker + " reader control"
		readerTaskID, err := direction.create(readerCtx, readerClient, reader, readerMarker, "-reader")
		if err != nil {
			incomplete = errors.Join(incomplete, err)
			continue
		}
		read := func(fn readFunc, client *attack.HTTPClient, principal attack.Principal, phase string) tenantRead {
			return fn(ownerCtx, client, principal, taskID, marker, direction.name+"-"+phase)
		}
		readerControl := direction.readSource(readerCtx, readerClient, reader, readerTaskID, readerMarker,
			pairID+"-"+direction.name+"-reader-control")
		sourceOwner := read(direction.readSource, ownerClient, owner, "source-owner")
		sourceOther := read(direction.readSource, readerClient, reader, "source-other")
		destOwner := read(direction.readDest, ownerClient, owner, "destination-owner")
		destOther := read(direction.readDest, readerClient, reader, "destination-other")
		destAnon := read(direction.readDest, anonClient, attack.Principal{}, "destination-anonymous")
		if readerControl.location == "" || sourceOwner.location == "" || destOwner.location == "" {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: task lacked a reader control or owner reads on both bindings",
				attack.ErrInconclusive))
			continue
		}
		if sourceOther.location != "" || destAnon.location != "" {
			continue
		}
		if !sourceOther.denied || sourceOther.unknown || !destAnon.denied || destAnon.unknown {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: task lacked a reliable source denial or anonymous destination control",
				attack.ErrInconclusive))
			continue
		}
		if destOther.location != "" {
			findings = append(findings, e.crossBindingFinding(direction.name, direction.source, direction.destination,
				owner, reader, destOther, routes))
		} else if !destOther.denied || destOther.unknown {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: cross-binding task read was not judged",
				attack.ErrInconclusive))
		}
	}
	return findings, incomplete
}

type crossBindingRoutePair struct {
	rpcURL, restBase                           string
	rpcOwner, rpcReader, restOwner, restReader *string
	disambiguate                               bool
}

const maxCrossBindingPairs = 4

type advertisedTenantSet struct {
	unscoped bool
	invalid  bool
	tenants  map[string]bool
}

func (s *advertisedTenantSet) add(tenant *string) {
	if tenant == nil {
		s.unscoped = true
	} else if *tenant == "" {
		s.invalid = true
	} else {
		if s.tenants == nil {
			s.tenants = make(map[string]bool)
		}
		s.tenants[*tenant] = true
	}
}

func (s *advertisedTenantSet) scopedFor(owner, reader string) bool {
	return s.tenants[owner] && s.tenants[reader]
}

type tenantRoutePair struct{ owner, reader *string }

func (s *advertisedTenantSet) pairs(owner, reader string) []tenantRoutePair {
	var pairs []tenantRoutePair
	if s.unscoped {
		pairs = append(pairs, tenantRoutePair{})
	}
	if s.scopedFor(owner, reader) {
		ownerRoute, readerRoute := owner, reader
		pairs = append(pairs, tenantRoutePair{&ownerRoute, &readerRoute})
	}
	return pairs
}

func crossBindingRoutes(rpcInterfaces []a2aDiscoveryInterface, restInterfaces []httpJSONInterface,
	baseURL, owner, reader string) ([]crossBindingRoutePair, bool) {
	rpcSets := make(map[string]*advertisedTenantSet)
	var rpcOrder []string
	for _, iface := range rpcInterfaces {
		if iface.ProtocolVersion != "1.0" {
			continue
		}
		rpcURL := pinToTargetOrigin(iface.URL, baseURL)
		if rpcSets[rpcURL] == nil {
			rpcSets[rpcURL] = &advertisedTenantSet{}
			rpcOrder = append(rpcOrder, rpcURL)
		}
		rpcSets[rpcURL].add(iface.Tenant)
	}
	restSets := make(map[string]*advertisedTenantSet)
	var restOrder []string
	for _, iface := range restInterfaces {
		if iface.version != "1.0" {
			continue
		}
		if restSets[iface.base] == nil {
			restSets[iface.base] = &advertisedTenantSet{}
			restOrder = append(restOrder, iface.base)
		}
		restSets[iface.base].add(iface.tenant)
	}
	var pairs []crossBindingRoutePair
	for _, rpcURL := range rpcOrder {
		for _, restBase := range restOrder {
			rpcSet, restSet := rpcSets[rpcURL], restSets[restBase]
			rpcRoutes, restRoutes := rpcSet.pairs(owner, reader), restSet.pairs(owner, reader)
			for _, rpcRoute := range rpcRoutes {
				for _, restRoute := range restRoutes {
					if len(pairs) == maxCrossBindingPairs {
						return pairs, true
					}
					pairs = append(pairs, crossBindingRoutePair{rpcURL: rpcURL, restBase: restBase,
						rpcOwner: rpcRoute.owner, rpcReader: rpcRoute.reader,
						restOwner: restRoute.owner, restReader: restRoute.reader,
						disambiguate: len(rpcRoutes)*len(restRoutes) > 1})
				}
			}
		}
	}
	return pairs, false
}

func crossBindingContext(ctx context.Context, routes crossBindingRoutePair, rpcTenant, restTenant *string) context.Context {
	ctx = withTenantRouting(ctx)
	registerTenantRoute(ctx, routes.rpcURL, "JSONRPC", rpcTenant)
	return withHTTPJSONInterface(ctx, httpJSONInterface{base: routes.restBase, tenant: restTenant, version: "1.0"})
}

func hasScopedJSONRPCAtURL(interfaces []a2aDiscoveryInterface, selectedURL, baseURL string) bool {
	for _, iface := range interfaces {
		if iface.Tenant != nil && pinToTargetOrigin(iface.URL, baseURL) == selectedURL {
			return true
		}
	}
	return false
}

func createCrossRPC(ctx context.Context, client *attack.HTTPClient, rpcURL string,
	owner attack.Principal, marker, randID string) (string, error) {
	requestID := "batesian-binding-create-rpc-" + randID
	resp, err := client.POST(ctx, rpcURL, restVersionHeaders("1.0", owner.Headers), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": "SendMessage",
		"params": map[string]interface{}{
			"configuration": map[string]interface{}{"returnImmediately": true},
			"message": map[string]interface{}{
				"role": 1, "parts": []interface{}{map[string]string{"text": marker}},
				"messageId": requestID,
			},
		},
	})
	if err != nil || !taskSetupReplyAccepted(resp, requestID) {
		return "", fmt.Errorf("%w: JSON-RPC task creation at %s did not return a correlated task", attack.ErrInconclusive, attack.RedactURL(rpcURL))
	}
	taskID, _ := extractTaskContext(resp.Body)
	if taskID == "" {
		return "", fmt.Errorf("%w: JSON-RPC task creation at %s returned no task ID", attack.ErrInconclusive, attack.RedactURL(rpcURL))
	}
	return taskID, nil
}

func createCrossREST(ctx context.Context, client *attack.HTTPClient, base string,
	owner attack.Principal, marker, randID string) (string, error) {
	sendURL := endpoint.AppendPath(base, "/message:send")
	headers := restVersionHeaders("1.0", owner.Headers)
	headers["Content-Type"] = "application/a2a+json"
	resp, err := client.POST(ctx, sendURL, headers, restTaskSendRequest(randID+"-binding-rest", marker, "1.0"))
	if err != nil || resp == nil || !resp.IsSuccess() || !resp.IsJSON() || isJSONRPCError(resp.Body) {
		return "", fmt.Errorf("%w: HTTP+JSON task creation at %s did not return a task", attack.ErrInconclusive, attack.RedactURL(sendURL))
	}
	taskID := restPushTaskID(resp)
	if taskID == "" {
		return "", fmt.Errorf("%w: HTTP+JSON task creation at %s returned no task ID", attack.ErrInconclusive, attack.RedactURL(sendURL))
	}
	return taskID, nil
}

func readCrossRPC(ctx context.Context, client *attack.HTTPClient, rpcURL string, headers map[string]string,
	taskID, marker, phase string) tenantRead {
	requestID := "batesian-binding-get-" + phase
	resp, err := client.POST(ctx, rpcURL, restVersionHeaders("1.0", headers), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": "GetTask",
		"params": map[string]interface{}{"id": taskID, "historyLength": 10},
	})
	if err != nil || resp == nil {
		return tenantRead{unknown: true}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusNotFound {
		return tenantRead{denied: true}
	}
	if !resp.IsSuccess() {
		return tenantRead{unknown: true}
	}
	_, code, hasError, valid := discoveryResponse(resp.Body, requestID)
	if !valid {
		return tenantRead{unknown: true}
	}
	if hasError {
		if code == -32001 || errMessageIsAuth(resp.Body) {
			return tenantRead{denied: true}
		}
		return tenantRead{unknown: true}
	}
	location, matched := taskReadMarkerLocation(resp.Body, taskID, marker)
	return tenantRead{method: "GetTask", location: location,
		matched: matched, unknown: location == ""}
}

func readCrossREST(ctx context.Context, client *attack.HTTPClient, base string, headers map[string]string,
	taskID, marker string) tenantRead {
	readURL := endpoint.AppendPath(base, "/tasks/"+url.PathEscape(taskID))
	u, err := url.Parse(readURL)
	if err != nil {
		return tenantRead{unknown: true}
	}
	query := u.Query()
	query.Set("historyLength", "10")
	u.RawQuery = query.Encode()
	resp, err := client.GET(ctx, u.String(), restVersionHeaders("1.0", headers))
	if err != nil || resp == nil {
		return tenantRead{unknown: true}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusNotFound {
		return tenantRead{denied: true}
	}
	if !resp.IsSuccess() || !resp.IsJSON() || isJSONRPCError(resp.Body) {
		return tenantRead{unknown: true}
	}
	location, matched := taskMarkerLocation(resp.Body, taskID, marker)
	return tenantRead{method: "GET /tasks/{id}", location: location,
		matched: matched, unknown: location == ""}
}

func (e *MultiTenantIsolationExecutor) crossBindingFinding(direction, source, destination string,
	owner, reader attack.Principal, read tenantRead, route crossBindingRoutePair) attack.Finding {
	displaySource, displayDestination := attack.RedactURL(source), attack.RedactURL(destination)
	routeIdentity := func(tenant *string) string {
		if tenant == nil {
			return "unscoped"
		}
		return "scoped:" + *tenant
	}
	pairSource := displaySource + "\x00" + displayDestination
	if route.disambiguate {
		pairSource += "\x00" + routeIdentity(route.rpcOwner) + "\x00" + routeIdentity(route.rpcReader) +
			"\x00" + routeIdentity(route.restOwner) + "\x00" + routeIdentity(route.restReader)
	}
	pairID := sha256.Sum256([]byte(pairSource))
	return attack.Finding{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "high", Confidence: attack.ConfirmedExploit,
		Title: "A2A task content crosses a tenant boundary on another advertised binding",
		Description: fmt.Sprintf("Principal %q (tenant %q) received principal %q's (tenant %q) probe text from a task through %s. The same principal was denied on the creation binding; the owner read the content on both bindings, and an anonymous destination read was denied.",
			reader.Name, reader.Tenant, owner.Name, owner.Tenant, read.method),
		Evidence: fmt.Sprintf("direction: %s\nsource: %s\ndestination: %s\nowner: %s (tenant %s)\nreader: %s (tenant %s)\nowner task and probe text: matched (values omitted)\nsource reader: denied\ndestination anonymous: denied\nmatched task content omitted",
			direction, displaySource, displayDestination, owner.Name, owner.Tenant, reader.Name, reader.Tenant),
		Remediation: e.rule.Remediation, TargetURL: displayDestination,
		FingerprintKey: accessFindingIdentity(fmt.Sprintf("cross-binding:%s:%x", direction, pairID), owner, reader),
		Chain: []attack.ChainStep{
			{Hop: 1, Principal: owner.Name, Action: "create task on " + displaySource, Outcome: "owner read probe text on both bindings"},
			{Hop: 2, Principal: reader.Name, Action: "read task on source binding", Outcome: "denied"},
			{Hop: 3, Principal: reader.Name, Action: "read task on destination binding", Outcome: "GRANTED - read owner's probe text"},
		},
	}
}
