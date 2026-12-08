package a2a

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
)

type restRouteSelection struct {
	owner, reader           attack.Principal
	ownerRoute, readerRoute *string
	single                  bool
}

func (e *MultiTenantIsolationExecutor) probeREST(ctx context.Context, target, randID string,
	a, b attack.Principal, clientA, clientB, unauthClient *attack.HTTPClient) ([]attack.Finding, error, bool) {
	interfaces := resolveHTTPJSONInterfaces(ctx, clientA, target)
	if len(interfaces) == 0 {
		return nil, nil, false
	}
	var findings []attack.Finding
	var incomplete error
	processed := map[string]bool{}
	for baseIndex, iface := range interfaces {
		base := iface.base
		key := base + "\x00" + iface.version
		if processed[key] {
			continue
		}
		processed[key] = true
		var advertised advertisedTenantSet
		for _, other := range interfaces {
			if other.base == base && other.version == iface.version {
				advertised.add(other.tenant)
			}
		}
		if advertised.invalid {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: HTTP+JSON interface at %s advertises an empty tenant route",
				attack.ErrInconclusive, attack.RedactURL(base)))
		}
		var selections []restRouteSelection
		if advertised.unscoped {
			selections = append(selections, restRouteSelection{owner: a, reader: b})
		}
		if advertised.scopedFor(a.Tenant, b.Tenant) {
			ownerRoute, readerRoute := a.Tenant, b.Tenant
			selections = append(selections, restRouteSelection{a, b, &ownerRoute, &readerRoute, false})
		} else {
			for _, principal := range []struct{ owner, reader attack.Principal }{{a, b}, {b, a}} {
				if advertised.tenants[principal.owner.Tenant] {
					ownerRoute := principal.owner.Tenant
					selections = append(selections, restRouteSelection{principal.owner, principal.reader,
						&ownerRoute, &ownerRoute, true})
				}
			}
		}
		if len(advertised.tenants) > 0 && !advertised.scopedFor(a.Tenant, b.Tenant) {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: HTTP+JSON interface at %s does not advertise routes for both configured tenants",
				attack.ErrInconclusive, attack.RedactURL(base)))
		}
		for tenant := range advertised.tenants {
			if tenant != a.Tenant && tenant != b.Tenant {
				incomplete = errors.Join(incomplete, fmt.Errorf("%w: HTTP+JSON interface at %s has an unmatched tenant route",
					attack.ErrInconclusive, attack.RedactURL(base)))
				break
			}
		}
		if len(selections) == 0 {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: HTTP+JSON interface at %s has no route for either configured tenant",
				attack.ErrInconclusive, attack.RedactURL(base)))
			continue
		}
		baseTested := false
		for selectionIndex, selection := range selections {
			ctxOwner := withHTTPJSONInterface(ctx, httpJSONInterface{base: base, tenant: selection.ownerRoute, version: iface.version})
			ctxReader := withHTTPJSONInterface(ctx, httpJSONInterface{base: base, tenant: selection.readerRoute, version: iface.version})
			ownerClient, readerClient := clientA, clientB
			if selection.owner.Tenant == b.Tenant {
				ownerClient, readerClient = clientB, clientA
			}
			for _, route := range restPushRoutes {
				if iface.version != "" && route.version != iface.version &&
					!(route.version == "0.3.0" && iface.version == "0.3") {
					continue
				}
				var routeFindings []attack.Finding
				var routeErr error
				var tested bool
				suffix := fmt.Sprintf("%s-%d-%d-%s", randID, baseIndex, selectionIndex, route.version)
				if selection.single {
					routeFindings, routeErr, tested = e.probeRESTSingleRoute(ctxOwner, ctxReader, base, route, suffix,
						selection.owner, selection.reader, ownerClient, readerClient, unauthClient)
				} else {
					binding := "http+json:" + route.version
					if selection.ownerRoute != nil && advertised.unscoped {
						binding += ":scoped"
					}
					routeFindings, routeErr, tested = e.probeRESTRoute(ctxOwner, ctxReader, base, route, binding, suffix,
						selection.owner, selection.reader, ownerClient, readerClient, unauthClient)
				}
				findings = append(findings, routeFindings...)
				incomplete = errors.Join(incomplete, routeErr)
				baseTested = baseTested || tested
			}
		}
		if !baseTested {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: advertised HTTP+JSON interface at %s yielded no testable owner tasks",
				attack.ErrInconclusive, attack.RedactURL(base)))
		}
	}
	return findings, incomplete, true
}

func (e *MultiTenantIsolationExecutor) probeRESTRoute(ctxA, ctxB context.Context, base string, route restPushRoute,
	binding, randID string, a, b attack.Principal, clientA, clientB, unauthClient *attack.HTTPClient) ([]attack.Finding, error, bool) {
	sendURL := endpoint.AppendPath(base, route.sendPath)
	markers := [2]string{
		"batesian mt probe " + a.Name + " " + randID,
		"batesian mt probe " + b.Name + " " + randID,
	}
	owners := [2]attack.Principal{a, b}
	clients := [2]*attack.HTTPClient{clientA, clientB}
	var tasks [2]string
	for i := range owners {
		headers := restVersionHeaders(route.version, owners[i].Headers)
		if route.version == "1.0" {
			headers["Content-Type"] = "application/a2a+json"
		}
		requestCtx := ctxA
		if i == 1 {
			requestCtx = ctxB
		}
		resp, err := clients[i].POST(requestCtx, sendURL, headers,
			restTaskSendRequest(randID+"-"+owners[i].Name, markers[i], route.version))
		if err != nil || resp == nil {
			return nil, fmt.Errorf("%w: REST task creation for %s did not answer", attack.ErrInconclusive, owners[i].Name), false
		}
		if i == 0 && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed) {
			return nil, nil, false
		}
		tasks[i] = restPushTaskID(resp)
		if tasks[i] == "" {
			return nil, classifyTaskSetup("creating a REST task as principal "+owners[i].Name,
				sendURL, principalCredentialPresent(clients[i], sendURL, owners[i].Headers), resp).err(), false
		}
		if !principalCredentialPresent(clients[i], sendURL, owners[i].Headers) {
			return nil, fmt.Errorf("%w: REST task creation for %s used no credential", attack.ErrInconclusive, owners[i].Name), false
		}
	}
	if tasks[0] == tasks[1] {
		return nil, fmt.Errorf("%w: two principals received the same REST task ID", attack.ErrInconclusive), false
	}
	tasksURL := endpoint.AppendPath(base, route.taskPath)
	read := func(client *attack.HTTPClient, headers map[string]string, taskID, marker, _ string) tenantRead {
		requestCtx := ctxA
		if taskID == tasks[1] {
			requestCtx = ctxB
		}
		return readRESTTenantTask(requestCtx, client, tasksURL, route, headers, taskID, marker)
	}
	findings, err := e.compareTaskReads(tasksURL, binding, tasks[0], tasks[1], markers[0], markers[1], a, b,
		clientA, clientB, unauthClient, false, read)
	return findings, err, true
}

func readRESTTenantTask(ctx context.Context, client *attack.HTTPClient, tasksURL string, route restPushRoute,
	headers map[string]string, taskID, marker string) tenantRead {
	readURL := endpoint.AppendPath(tasksURL, "/"+url.PathEscape(taskID))
	u, err := url.Parse(readURL)
	if err != nil {
		return tenantRead{unknown: true}
	}
	query := u.Query()
	query.Set("historyLength", "10")
	u.RawQuery = query.Encode()
	resp, err := client.GET(ctx, u.String(), restVersionHeaders(route.version, headers))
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
	return tenantRead{method: "GET " + route.taskPath + "/{id}", location: location,
		matched: matched, unknown: !matched}
}

func (e *MultiTenantIsolationExecutor) probeRESTSingleRoute(ownerCtx, readerCtx context.Context, base string,
	route restPushRoute, randID string, owner, reader attack.Principal,
	ownerClient, readerClient, unauthClient *attack.HTTPClient) ([]attack.Finding, error, bool) {
	sendURL := endpoint.AppendPath(base, route.sendPath)
	marker := "batesian mt probe " + owner.Name + " " + randID
	headers := restVersionHeaders(route.version, owner.Headers)
	if route.version == "1.0" {
		headers["Content-Type"] = "application/a2a+json"
	}
	resp, err := ownerClient.POST(ownerCtx, sendURL, headers,
		restTaskSendRequest(randID+"-"+owner.Name, marker, route.version))
	if err != nil || resp == nil {
		return nil, fmt.Errorf("%w: REST task creation for %s did not answer", attack.ErrInconclusive, owner.Name), false
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil, nil, false
	}
	taskID := restPushTaskID(resp)
	if taskID == "" {
		return nil, classifyTaskSetup("creating a REST task as principal "+owner.Name,
			sendURL, principalCredentialPresent(ownerClient, sendURL, owner.Headers), resp).err(), false
	}
	if !principalCredentialPresent(ownerClient, sendURL, owner.Headers) {
		return nil, fmt.Errorf("%w: REST task creation for %s used no credential", attack.ErrInconclusive, owner.Name), false
	}
	tasksURL := endpoint.AppendPath(base, route.taskPath)
	ownerRead := readRESTTenantTask(ownerCtx, ownerClient, tasksURL, route, owner.Headers, taskID, marker)
	anonRead := readRESTTenantTask(ownerCtx, unauthClient, tasksURL, route, nil, taskID, marker)
	readerRead := readRESTTenantTask(readerCtx, readerClient, tasksURL, route, reader.Headers, taskID, marker)
	if ownerRead.location == "" || anonRead.unknown || !anonRead.denied || anonRead.location != "" {
		return nil, fmt.Errorf("%w: single-route REST task lacked an owner read or anonymous denial",
			attack.ErrInconclusive), true
	}
	if readerRead.location != "" {
		finding := e.singleRouteFinding(tasksURL, "http+json:"+route.version+":single-scoped", reader, owner, readerRead)
		return []attack.Finding{finding}, nil, true
	}
	if readerRead.unknown || !readerRead.denied {
		return nil, fmt.Errorf("%w: cross-tenant REST read on a single scoped route was not judged",
			attack.ErrInconclusive), true
	}
	return nil, nil, true
}
