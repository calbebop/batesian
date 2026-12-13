package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/calbebop/batesian/internal/attack"
)

// CacheScopeExecutor compares public cache hints across two authorization contexts.
type CacheScopeExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("mcp-cache-scope", func(rc attack.RuleContext) attack.Executor {
		return &CacheScopeExecutor{rule: rc}
	})
}

func NewCacheScopeExecutor(rc attack.RuleContext) *CacheScopeExecutor {
	return &CacheScopeExecutor{rule: rc}
}

type cacheSnapshot struct {
	payload  []byte
	raw      []byte
	scope    string
	ttlMs    int64
	count    int
	received time.Time
	cursor   string
	more     bool
	valid    bool
}

type cacheSurface struct {
	method     string
	field      string
	capability string
	params     map[string]interface{}
	principal  int // 0: both; 1: first; 2: second
	ordinal    int
	total      int
	page       int
}

var cacheListSurfaces = []cacheSurface{
	{method: "tools/list", field: "tools", capability: "tools", page: 1},
	{method: "prompts/list", field: "prompts", capability: "prompts", page: 1},
	{method: "resources/list", field: "resources", capability: "resources", page: 1},
	{method: "resources/templates/list", field: "resourceTemplates", capability: "resources", page: 1},
}

const maxCacheListPages = 3

func (e *CacheScopeExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	a, b, err := cacheScopePrincipals(opts)
	if err != nil {
		return nil, err
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewUnauthHTTPClient(opts, vars)

	var session mcpSession
	var firstA, firstB cacheSnapshot
	for _, endpoint := range modernDiscoveryEndpoints(vars.BaseURL, "") {
		candidate := mcpSession{Endpoint: endpoint, Era: EraModern}
		aResult, aErr := cacheScopeFetch(ctx, client, candidate, a, 1, cacheSurface{method: "server/discover"})
		bResult, bErr := cacheScopeFetch(ctx, client, candidate, b, 2, cacheSurface{method: "server/discover"})
		if aErr != nil || bErr != nil || !modernWireAdvertised(aResult.raw) || !modernWireAdvertised(bResult.raw) {
			continue
		}
		session, firstA, firstB = candidate, aResult, bResult
		break
	}
	if session.Endpoint == "" {
		return nil, fmt.Errorf("%w: two principals could not discover the same modern MCP endpoint at %s",
			attack.ErrInconclusive, vars.BaseURL)
	}

	var findings []attack.Finding
	var incomplete []error
	seenListCursors := map[string][2]map[string]bool{}
	firstListScopes := map[string][2]string{}
	checks := append([]cacheSurface{{method: "server/discover"}}, cacheListSurfaces...)
	principals := [2]taskPrincipal{a, b}
	discovery := [2]cacheSnapshot{firstA, firstB}
	for i := 0; i < len(checks); i++ {
		surface := checks[i]
		requestID := 100 + 4*i
		label := surface.method
		if surface.page > 0 {
			label = fmt.Sprintf("%s page %d", surface.method, surface.page)
		}
		if surface.capability != "" && (!cacheSupports(firstA.raw, surface.capability) ||
			!cacheSupports(firstB.raw, surface.capability)) {
			continue
		}
		var first, repeat [2]cacheSnapshot
		var ready [2]bool
		var fetched [2]bool
		for p, principal := range principals {
			if surface.principal != 0 && surface.principal != p+1 {
				continue
			}
			if surface.method == "server/discover" {
				first[p], fetched[p] = discovery[p], true
			} else {
				var fetchErr error
				first[p], fetchErr = cacheScopeFetch(ctx, client, session, principal, requestID+p, surface)
				if fetchErr != nil {
					incomplete = append(incomplete, fmt.Errorf("%w: %s was unavailable for %s",
						attack.ErrInconclusive, label, principal.name))
					continue
				}
				fetched[p] = true
			}
		}
		for p, principal := range principals {
			if !fetched[p] {
				continue
			}
			var fetchErr error
			repeat[p], fetchErr = cacheScopeFetch(ctx, client, session, principal, requestID+2+p, surface)
			if fetchErr != nil {
				incomplete = append(incomplete, fmt.Errorf("%w: %s could not be repeated for %s",
					attack.ErrInconclusive, label, principal.name))
				continue
			}
			if !bytes.Equal(first[p].payload, repeat[p].payload) || first[p].scope != repeat[p].scope {
				incomplete = append(incomplete, fmt.Errorf("%w: %s changed within %s's repeated reads",
					attack.ErrInconclusive, label, principal.name))
				continue
			}
			ready[p] = true
		}
		if surface.page > 0 {
			initial := firstListScopes[surface.method]
			var changes []string
			var next [2]string
			seen := seenListCursors[surface.method]
			for p, principal := range principals {
				if !ready[p] {
					continue
				}
				if surface.page == 1 {
					initial[p] = first[p].scope
				} else if validCacheScope(initial[p]) && validCacheScope(first[p].scope) &&
					initial[p] != first[p].scope {
					changes = append(changes, fmt.Sprintf("%s: page 1 %s, page %d %s",
						principal.name, initial[p], surface.page, first[p].scope))
				}
				if !first[p].valid {
					incomplete = append(incomplete, fmt.Errorf("%w: %s page %d returned an invalid cursor for %s",
						attack.ErrInconclusive, surface.method, surface.page, principal.name))
				} else if first[p].more {
					if seen[p] == nil {
						seen[p] = map[string]bool{}
					}
					if seen[p][first[p].cursor] {
						incomplete = append(incomplete, fmt.Errorf("%w: %s repeated a list cursor for %s",
							attack.ErrInconclusive, surface.method, principal.name))
					} else if surface.page == maxCacheListPages {
						incomplete = append(incomplete, fmt.Errorf("%w: %s listing for %s exceeded %d pages",
							attack.ErrInconclusive, surface.method, principal.name, maxCacheListPages))
					} else {
						seen[p][first[p].cursor] = true
						next[p] = first[p].cursor
					}
				}
			}
			firstListScopes[surface.method] = initial
			seenListCursors[surface.method] = seen
			if len(changes) > 0 {
				findings = append(findings, attack.Finding{
					RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "medium",
					Confidence:  attack.RiskIndicator,
					Title:       fmt.Sprintf("MCP %s changes cache scope between list pages", surface.method),
					Description: fmt.Sprintf("%s returned stable list pages with different cache scopes in the same pagination flow. MCP requires one cache scope across all pages of a list. A public page may be shared across authorization contexts; this check does not establish that a cache shared it.", surface.method),
					Evidence:    fmt.Sprintf("method: %s\n%s\nlist content and cursors omitted", surface.method, strings.Join(changes, "\n")),
					Remediation: e.rule.Remediation, TargetURL: session.Endpoint,
				})
			}
			if next[0] != "" && next[0] == next[1] {
				checks = append(checks, cacheSurface{method: surface.method, field: surface.field,
					capability: surface.capability, params: map[string]interface{}{"cursor": next[0]}, page: surface.page + 1})
			} else {
				for p, cursor := range next {
					if cursor != "" {
						checks = append(checks, cacheSurface{method: surface.method, field: surface.field,
							capability: surface.capability, params: map[string]interface{}{"cursor": cursor},
							principal: p + 1, page: surface.page + 1})
					}
				}
			}
		}
		if surface.method == "resources/list" && surface.page == 1 && ready[0] && ready[1] {
			aPages, aPageErr := cacheResourcePages(ctx, client, session, a, first[0], 300)
			bPages, bPageErr := cacheResourcePages(ctx, client, session, b, first[1], 310)
			if aPageErr != nil {
				incomplete = append(incomplete, aPageErr)
			}
			if bPageErr != nil {
				incomplete = append(incomplete, bPageErr)
			}
			uris := cacheSharedResourceURIs(aPages, bPages)
			for j, uri := range uris {
				checks = append(checks, cacheSurface{
					method: "resources/read", field: "contents", capability: "resources",
					params: map[string]interface{}{"uri": uri}, ordinal: j + 1, total: len(uris),
				})
			}
		}
		if !ready[0] || !ready[1] || bytes.Equal(first[0].payload, first[1].payload) ||
			!cachePublic(first[0], repeat[0]) || !cachePublic(first[1], repeat[1]) ||
			first[0].ttlMs <= first[1].received.Sub(first[0].received).Milliseconds() ||
			first[1].ttlMs <= repeat[0].received.Sub(first[1].received).Milliseconds() {
			continue
		}
		subject := ""
		if surface.ordinal != 0 {
			subject = fmt.Sprintf("\nshared resource: %d of %d (URI omitted)", surface.ordinal, surface.total)
		} else if surface.page > 1 {
			subject = fmt.Sprintf("\nlist page: %d (cursor omitted)", surface.page)
		}
		principalEvidence := fmt.Sprintf("principal %s: %d item(s), public TTL %d ms\nprincipal %s: %d item(s), public TTL %d ms",
			a.name, first[0].count, first[0].ttlMs, b.name, first[1].count, first[1].ttlMs)
		if surface.method == "server/discover" {
			principalEvidence = fmt.Sprintf("principal %s: public TTL %d ms\nprincipal %s: public TTL %d ms",
				a.name, first[0].ttlMs, b.name, first[1].ttlMs)
		}
		findings = append(findings, attack.Finding{
			RuleID:     e.rule.ID,
			RuleName:   e.rule.Name,
			Severity:   "medium",
			Confidence: attack.RiskIndicator,
			Title:      fmt.Sprintf("MCP %s advertises different principal results as publicly cacheable", surface.method),
			Description: fmt.Sprintf("%s returned different stable results to %s and %s for the same request, while both responses declared a positive public cache lifetime. A shared client or gateway may serve one principal's result to the other. This proves a cache-scope mismatch, but does not prove a client actually shared the result.",
				surface.method, a.name, b.name),
			Evidence: fmt.Sprintf("method: %s%s\n%s\nA-B-A-B results were stable within each principal and different across principals; response content omitted",
				surface.method, subject, principalEvidence),
			Remediation: e.rule.Remediation,
			TargetURL:   session.Endpoint,
		})
	}
	return findings, errors.Join(incomplete...)
}

func cacheScopePrincipals(opts attack.Options) (taskPrincipal, taskPrincipal, error) {
	if len(opts.Principals) < 2 {
		return taskPrincipal{}, taskPrincipal{}, fmt.Errorf("%w: cache-scope comparison requires two configured principals",
			attack.ErrInconclusive)
	}
	a, err := configuredTaskPrincipal(opts.Principals[0])
	if err != nil {
		return a, taskPrincipal{}, err
	}
	b, err := configuredTaskPrincipal(opts.Principals[1])
	if err != nil {
		return a, b, err
	}
	if len(principalIdentityHeaders(a)) == 0 || len(principalIdentityHeaders(b)) == 0 || samePrincipalIdentity(a, b) {
		return a, b, fmt.Errorf("%w: cache-scope comparison requires two distinct principal identities",
			attack.ErrInconclusive)
	}
	return a, b, nil
}

func cacheScopeFetch(ctx context.Context, client *attack.HTTPClient, session mcpSession, principal taskPrincipal,
	id int, surface cacheSurface) (cacheSnapshot, error) {
	headers, body := session.request(id, surface.method, surface.params)
	identity := map[string]string{}
	attachPrincipal(identity, principal)
	for key, value := range headers {
		identity[key] = value
	}
	resp, err := client.POST(ctx, session.Endpoint, identity, body)
	verdict, envelope := classifyProbe(resp, err, id)
	if verdict != probeAnswered || !validRPCResult(envelope) {
		return cacheSnapshot{}, fmt.Errorf("%w: %s did not return a successful result", attack.ErrInconclusive, surface.method)
	}
	result, ok := envelope["result"].(map[string]interface{})
	if !ok || result["resultType"] != "complete" {
		return cacheSnapshot{}, fmt.Errorf("%w: %s returned no complete result", attack.ErrInconclusive, surface.method)
	}
	snapshot := cacheSnapshot{raw: resp.Body, received: time.Now()}
	if surface.page > 0 {
		snapshot.cursor, snapshot.more, snapshot.valid = resourcesListCursor(result)
	}
	snapshot.scope, _ = result["cacheScope"].(string)
	if ttl, ok := result["ttlMs"].(json.Number); ok {
		if value, parseErr := strconv.ParseInt(ttl.String(), 10, 64); parseErr == nil && value > 0 {
			snapshot.ttlMs = value
		}
	}
	copyResult := make(map[string]interface{}, len(result))
	for key, value := range result {
		if key != "ttlMs" && key != "cacheScope" {
			copyResult[key] = value
		}
	}
	if surface.field != "" {
		items, ok := result[surface.field].([]interface{})
		if !ok {
			return cacheSnapshot{}, fmt.Errorf("%w: %s returned no %s array",
				attack.ErrInconclusive, surface.method, surface.field)
		}
		snapshot.count = len(items)
		canonical := make([]string, 0, len(items))
		for _, item := range items {
			encoded, marshalErr := json.Marshal(item)
			if marshalErr != nil {
				return cacheSnapshot{}, marshalErr
			}
			canonical = append(canonical, string(encoded))
		}
		if surface.method != "resources/read" {
			sort.Strings(canonical)
		}
		copyResult[surface.field] = canonical
	}
	var marshalErr error
	snapshot.payload, marshalErr = json.Marshal(copyResult)
	return snapshot, marshalErr
}

func validCacheScope(scope string) bool {
	return scope == "public" || scope == "private"
}

func cacheResourcePages(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, first cacheSnapshot, id int) ([][]string, error) {
	var pages [][]string
	seenCursors := map[string]bool{}
	raw := first.raw
	for page := range maxCacheListPages {
		envelope, ok := parseResponseBody(raw)
		if !ok {
			return pages, fmt.Errorf("%w: resource list page %d was malformed",
				attack.ErrInconclusive, page+1)
		}
		result, _ := envelope["result"].(map[string]interface{})
		uris, ok := listedResourceURIs(result)
		if !ok {
			return pages, fmt.Errorf("%w: resource list page %d had invalid entries",
				attack.ErrInconclusive, page+1)
		}
		pages = append(pages, uris)
		cursor, more, valid := resourcesListCursor(result)
		if !valid {
			return pages, fmt.Errorf("%w: resource list page %d had an invalid cursor",
				attack.ErrInconclusive, page+1)
		}
		if !more {
			return pages, nil
		}
		if seenCursors[cursor] || page+1 == maxCacheListPages {
			return pages, fmt.Errorf("%w: resource listing stopped before the final page",
				attack.ErrInconclusive)
		}
		seenCursors[cursor] = true
		next, err := cacheScopeFetch(ctx, client, session, principal, id+page,
			cacheSurface{method: "resources/list", field: "resources", params: map[string]interface{}{"cursor": cursor}})
		if err != nil {
			return pages, fmt.Errorf("%w: resource list page %d was unavailable",
				attack.ErrInconclusive, page+2)
		}
		raw = next.raw
	}
	return pages, nil
}

func cacheSharedResourceURIs(aPages, bPages [][]string) []string {
	bURIs := map[string]bool{}
	for _, page := range bPages {
		for _, uri := range page {
			bURIs[uri] = true
		}
	}
	sharedPages := make([][]string, len(aPages))
	for i, page := range aPages {
		for _, uri := range page {
			if bURIs[uri] {
				sharedPages[i] = append(sharedPages[i], uri)
			}
		}
	}
	return sampleResourceURIs(sharedPages)
}

func cacheSupports(raw []byte, capability string) bool {
	return (mcpSession{RawInit: raw}).ServerSupports(capability)
}

func cachePublic(first, repeat cacheSnapshot) bool {
	return first.scope == "public" && repeat.scope == "public" && first.ttlMs > 0 && repeat.ttlMs > 0
}
