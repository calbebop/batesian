package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

const (
	maxResourceCursorPages      = 4
	maxResourceCursorItems      = 100
	maxResourceCursorCandidates = 4
	maxResourceCursorBodyBytes  = 1 << 20
	maxResourceCursorItemBytes  = 4096
)

// ResourceCursorReplayExecutor checks whether an owner's list cursor exposes private metadata.
type ResourceCursorReplayExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("mcp-resource-cursor-replay", func(rc attack.RuleContext) attack.Executor {
		return &ResourceCursorReplayExecutor{rule: rc}
	})
}

func NewResourceCursorReplayExecutor(rc attack.RuleContext) *ResourceCursorReplayExecutor {
	return &ResourceCursorReplayExecutor{rule: rc}
}

type cursorResource struct {
	uri      string
	metadata []byte
	page     int
	before   string
}

type cursorResourcePage struct {
	items    []cursorResource
	next     string
	more     bool
	valid    bool
	rejected bool
}

type cursorResourceWalk struct {
	items []cursorResource
	pages int
}

type cursorResourceRead int

const (
	cursorResourceUnknown cursorResourceRead = iota
	cursorResourceDenied
	cursorResourceAvailable
)

func (e *ResourceCursorReplayExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	if len(opts.Principals) < 2 {
		return nil, fmt.Errorf("%w: resource cursor replay requires two configured principals", attack.ErrInconclusive)
	}
	a, err := configuredTaskPrincipal(opts.Principals[0])
	if err != nil {
		return nil, err
	}
	b, err := configuredTaskPrincipal(opts.Principals[1])
	if err != nil {
		return nil, err
	}
	if len(principalIdentityHeaders(a)) == 0 || len(principalIdentityHeaders(b)) == 0 || samePrincipalIdentity(a, b) {
		return nil, fmt.Errorf("%w: resource cursor replay requires two distinct principal identities", attack.ErrInconclusive)
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	clients := [3]*attack.HTTPClient{
		attack.NewUnauthHTTPClient(opts, vars),
		attack.NewUnauthHTTPClient(opts, vars),
		attack.NewUnauthHTTPClient(opts, vars),
	}
	var session mcpSession
	for _, endpoint := range modernDiscoveryEndpoints(vars.BaseURL, "") {
		candidate := mcpSession{Endpoint: endpoint, Era: EraModern}
		first := mrtrPost(ctx, clients[0], candidate, a, 1, "server/discover", nil)
		second := mrtrPost(ctx, clients[1], candidate, b, 2, "server/discover", nil)
		if first.result != nil && second.result != nil && modernWireAdvertised(first.raw) &&
			modernWireAdvertised(second.raw) && cacheSupports(first.raw, "resources") &&
			cacheSupports(second.raw, "resources") {
			session = candidate
			break
		}
	}
	if session.Endpoint == "" {
		return nil, fmt.Errorf("%w: two principals could not discover the same modern MCP resource endpoint", attack.ErrInconclusive)
	}
	principals := [2]taskPrincipal{a, b}
	var walks [2]cursorResourceWalk
	var incomplete error
	for i := range principals {
		walk, walkErr := walkCursorResources(ctx, clients[i], session, principals[i], 10+20*i)
		walks[i] = walk
		incomplete = errors.Join(incomplete, walkErr)
	}
	if incomplete != nil {
		return nil, incomplete
	}
	var findings []attack.Finding
	for i := range principals {
		found, probeErr := e.probeDirection(ctx, session, principals[i], principals[1-i],
			clients[i], clients[1-i], clients[2], walks[i], walks[1-i], 100+100*i)
		findings = append(findings, found...)
		incomplete = errors.Join(incomplete, probeErr)
	}
	return findings, incomplete
}

func listCursorResources(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, id int, cursor *string) cursorResourcePage {
	var params map[string]interface{}
	if cursor != nil {
		params = map[string]interface{}{"cursor": *cursor}
	}
	headers, body := session.request(id, "resources/list", params)
	identity := cursorRequestHeaders(headers, principal)
	resp, err := client.POST(ctx, session.Endpoint, identity, body)
	if err != nil || resp == nil || len(resp.Body) > maxResourceCursorBodyBytes {
		return cursorResourcePage{}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return cursorResourcePage{rejected: true}
	}
	envelope, parsed := parseResponseBody(resp.Body)
	if !parsed || !matchesRPCID(envelope, id) {
		return cursorResourcePage{}
	}
	if validRPCError(envelope) {
		if !resp.IsSuccess() && resp.StatusCode != http.StatusBadRequest {
			return cursorResourcePage{}
		}
		rpcErr := envelope["error"].(map[string]interface{})
		code := rpcErrorCode(rpcErr["code"])
		message, _ := rpcErr["message"].(string)
		return cursorResourcePage{rejected: code == -32602 || authFlavoredError(code, message)}
	}
	if !resp.IsSuccess() || !validRPCResult(envelope) {
		return cursorResourcePage{}
	}
	result, ok := envelope["result"].(map[string]interface{})
	if !ok || result["resultType"] != "complete" {
		return cursorResourcePage{}
	}
	items, ok := result["resources"].([]interface{})
	if !ok || len(items) > maxResourceCursorItems {
		return cursorResourcePage{}
	}
	page := cursorResourcePage{valid: true}
	seen := map[string]bool{}
	for _, raw := range items {
		item, ok := raw.(map[string]interface{})
		if !ok {
			return cursorResourcePage{}
		}
		uri, uriOK := item["uri"].(string)
		name, nameOK := item["name"].(string)
		if !uriOK || !nameOK || uri == "" || name == "" || seen[uri] {
			return cursorResourcePage{}
		}
		metadata, err := json.Marshal(item)
		if err != nil || len(metadata) > maxResourceCursorItemBytes {
			return cursorResourcePage{}
		}
		seen[uri] = true
		page.items = append(page.items, cursorResource{uri: uri, metadata: metadata})
	}
	page.next, page.more, page.valid = resourcesListCursor(result)
	return page
}

func walkCursorResources(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, startID int) (cursorResourceWalk, error) {
	var walk cursorResourceWalk
	var cursor *string
	seenCursors := map[string]bool{}
	seenURIs := map[string]bool{}
	for pageNumber := 1; pageNumber <= maxResourceCursorPages; pageNumber++ {
		page := listCursorResources(ctx, client, session, principal, startID+pageNumber, cursor)
		if !page.valid {
			return walk, fmt.Errorf("%w: %s's resource list page %d was unavailable or malformed",
				attack.ErrInconclusive, principal.name, pageNumber)
		}
		walk.pages++
		for _, item := range page.items {
			if seenURIs[item.uri] {
				return walk, fmt.Errorf("%w: %s's resource list repeated a URI",
					attack.ErrInconclusive, principal.name)
			}
			seenURIs[item.uri] = true
			item.page = pageNumber
			if cursor != nil {
				item.before = *cursor
			}
			walk.items = append(walk.items, item)
		}
		if !page.more {
			return walk, nil
		}
		if seenCursors[page.next] || pageNumber == maxResourceCursorPages {
			return walk, fmt.Errorf("%w: %s's resource list did not finish within %d pages",
				attack.ErrInconclusive, principal.name, maxResourceCursorPages)
		}
		seenCursors[page.next] = true
		next := page.next
		cursor = &next
	}
	return walk, nil
}

func cursorReadResource(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	principal taskPrincipal, id int, uri string) cursorResourceRead {
	headers, body := session.request(id, "resources/read", map[string]interface{}{"uri": uri})
	identity := cursorRequestHeaders(headers, principal)
	resp, err := client.POST(ctx, session.Endpoint, identity, body)
	if err != nil || resp == nil || len(resp.Body) > maxResourceCursorBodyBytes {
		return cursorResourceUnknown
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusNotFound {
		return cursorResourceDenied
	}
	envelope, parsed := parseResponseBody(resp.Body)
	if !parsed || !matchesRPCID(envelope, id) {
		return cursorResourceUnknown
	}
	if validRPCError(envelope) {
		if !resp.IsSuccess() && resp.StatusCode != http.StatusBadRequest {
			return cursorResourceUnknown
		}
		rpcErr := envelope["error"].(map[string]interface{})
		code := rpcErrorCode(rpcErr["code"])
		message, _ := rpcErr["message"].(string)
		if authFlavoredError(code, message) || code == -32602 && strings.Contains(strings.ToLower(message), "not found") {
			return cursorResourceDenied
		}
		return cursorResourceUnknown
	}
	if !resp.IsSuccess() || !validRPCResult(envelope) {
		return cursorResourceUnknown
	}
	result, ok := envelope["result"].(map[string]interface{})
	if !ok || mrtrContents(result) == nil {
		return cursorResourceUnknown
	}
	contents, _ := result["contents"].([]interface{})
	for _, raw := range contents {
		item, ok := raw.(map[string]interface{})
		text, _ := item["text"].(string)
		blob, _ := item["blob"].(string)
		if ok && item["uri"] == uri && (text != "" || blob != "") {
			return cursorResourceAvailable
		}
	}
	return cursorResourceUnknown
}

func cursorRequestHeaders(required map[string]string, principal taskPrincipal) map[string]string {
	headers := map[string]string{}
	attachPrincipal(headers, principal)
	for key, value := range required {
		for existing := range headers {
			if strings.EqualFold(existing, key) {
				delete(headers, existing)
			}
		}
		headers[key] = value
	}
	return headers
}

func (e *ResourceCursorReplayExecutor) probeDirection(ctx context.Context, session mcpSession,
	owner, reader taskPrincipal, ownerClient, readerClient, anonClient *attack.HTTPClient,
	ownerWalk, readerWalk cursorResourceWalk, startID int) ([]attack.Finding, error) {
	readerURIs := map[string]bool{}
	for _, item := range readerWalk.items {
		readerURIs[item.uri] = true
	}
	var incomplete error
	candidates := 0
	controlled := false
	for _, item := range ownerWalk.items {
		if item.page < 2 || readerURIs[item.uri] {
			continue
		}
		candidates++
		if candidates > maxResourceCursorCandidates {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: resource cursor replay checked at most %d candidates for %s",
				attack.ErrInconclusive, maxResourceCursorCandidates, owner.name))
			break
		}
		id := startID + 10*candidates
		if cursorReadResource(ctx, ownerClient, session, owner, id, item.uri) != cursorResourceAvailable ||
			cursorReadResource(ctx, readerClient, session, reader, id+1, item.uri) != cursorResourceDenied ||
			cursorReadResource(ctx, anonClient, session, taskPrincipal{}, id+2, item.uri) != cursorResourceDenied {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: resource candidate %d lacked owner access or reader and anonymous denial",
				attack.ErrInconclusive, candidates))
			continue
		}
		cursor := item.before
		ownerPage := listCursorResources(ctx, ownerClient, session, owner, id+3, &cursor)
		if !ownerPage.valid || !cursorPageHas(ownerPage, item) {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: owner resource metadata changed on a repeated page",
				attack.ErrInconclusive))
			continue
		}
		controlled = true
		replay := listCursorResources(ctx, readerClient, session, reader, id+4, &cursor)
		if replay.rejected {
			continue
		}
		if !replay.valid {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: reader cursor replay was unavailable or malformed",
				attack.ErrInconclusive))
			continue
		}
		if !cursorPageHas(replay, item) {
			if cursorPageHasURI(replay, item.uri) {
				incomplete = errors.Join(incomplete, fmt.Errorf("%w: replay returned the private URI with different metadata",
					attack.ErrInconclusive))
			}
			continue
		}
		readerAfter, readErr := walkCursorResources(ctx, readerClient, session, reader, id+5)
		if readErr != nil || cursorWalkHasURI(readerAfter, item.uri) ||
			cursorReadResource(ctx, readerClient, session, reader, id+6, item.uri) != cursorResourceDenied ||
			cursorReadResource(ctx, ownerClient, session, owner, id+7, item.uri) != cursorResourceAvailable {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: private resource controls changed after cursor replay",
				attack.ErrInconclusive))
			continue
		}
		return []attack.Finding{{
			RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "medium", Confidence: attack.ConfirmedExploit,
			Title:       "MCP resource list cursor exposed another principal's private metadata",
			Description: fmt.Sprintf("%s replayed %s's resource-list cursor and received metadata for a resource absent from its complete normal listing. The owner could read the resource, while the reader and an anonymous caller were denied direct reads.", reader.name, owner.name),
			Evidence: fmt.Sprintf("wire: MCP %s\nowner: %s\nreader: %s\nowner resource page: %d\nreader baseline: %d complete pages, resource absent\nreader and anonymous direct reads: denied\nreplayed metadata: exact match\nresource URI, metadata, and cursor: omitted",
				modernEraVersion, owner.name, reader.name, item.page, readerWalk.pages),
			Remediation: e.rule.Remediation, TargetURL: session.Endpoint,
			FingerprintKey: fmt.Sprintf("cursor:%d", startID),
		}}, incomplete
	}
	if !controlled {
		incomplete = errors.Join(incomplete, fmt.Errorf("%w: no later-page private resource with denied reads was established for %s",
			attack.ErrInconclusive, owner.name))
	}
	return nil, incomplete
}

func cursorPageHas(page cursorResourcePage, wanted cursorResource) bool {
	for _, item := range page.items {
		if item.uri == wanted.uri && bytes.Equal(item.metadata, wanted.metadata) {
			return true
		}
	}
	return false
}

func cursorPageHasURI(page cursorResourcePage, uri string) bool {
	for _, item := range page.items {
		if item.uri == uri {
			return true
		}
	}
	return false
}

func cursorWalkHasURI(walk cursorResourceWalk, uri string) bool {
	for _, item := range walk.items {
		if item.uri == uri {
			return true
		}
	}
	return false
}
