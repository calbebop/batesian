package mcp_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

type resourceCursorFixture struct {
	mode       string
	mu         sync.Mutex
	ownerPage  int
	replaySeen bool
}

func (f *resourceCursorFixture) ownerCursor() string {
	if f.mode == "empty-cursor" {
		return ""
	}
	return "owner-next"
}

func cursorResourceMetadata(principal string) map[string]string {
	return map[string]string{
		"uri":         "resource://" + principal + "/private",
		"name":        "private-" + principal,
		"description": "private metadata for " + principal,
	}
}

func (f *resourceCursorFixture) serve(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID     json.RawMessage        `json:"id"`
		Method string                 `json:"method"`
		Params map[string]interface{} `json:"params"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	meta, _ := request.Params["_meta"].(map[string]interface{})
	if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
		r.Header.Get("Mcp-Method") != request.Method ||
		meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" {
		http.Error(w, "wrong wire", http.StatusBadRequest)
		return
	}
	respond := func(result interface{}, id json.RawMessage) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
	}
	refuse := func(code int, message string) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": request.ID,
			"error": map[string]interface{}{"code": code, "message": message}})
	}
	complete := func(fields map[string]interface{}) map[string]interface{} {
		fields["resultType"] = "complete"
		fields["ttlMs"] = 0
		fields["cacheScope"] = "private"
		return fields
	}
	principal := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch request.Method {
	case "server/discover":
		if principal != "A" && principal != "B" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		respond(complete(map[string]interface{}{"supportedVersions": []string{"2026-07-28"},
			"capabilities": map[string]interface{}{"resources": map[string]interface{}{}}}), request.ID)
	case "resources/list":
		if principal != "A" && principal != "B" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		cursor, hasCursor := request.Params["cursor"]
		if !hasCursor {
			result := complete(map[string]interface{}{"resources": []interface{}{
				map[string]string{"uri": "resource://shared", "name": "shared"},
			}})
			if principal != "A" || f.mode != "no-owner-later" {
				next := "reader-next"
				if principal == "A" {
					next = f.ownerCursor()
				}
				result["nextCursor"] = next
			}
			f.mu.Lock()
			visible := f.replaySeen && f.mode == "after-visible" && principal == "B"
			f.mu.Unlock()
			if visible {
				result["resources"] = []interface{}{
					map[string]string{"uri": "resource://shared", "name": "shared"}, cursorResourceMetadata("A"),
				}
			}
			respond(result, request.ID)
			return
		}
		value, ok := cursor.(string)
		if !ok {
			refuse(-32602, "invalid cursor")
			return
		}
		if principal == "A" && value == f.ownerCursor() {
			f.mu.Lock()
			f.ownerPage++
			count := f.ownerPage
			f.mu.Unlock()
			item := cursorResourceMetadata("A")
			if f.mode == "unstable-owner" && count > 1 {
				item["description"] = "changed metadata"
			}
			result := complete(map[string]interface{}{"resources": []interface{}{item}})
			if f.mode == "loop-cursor" {
				result["nextCursor"] = f.ownerCursor()
			}
			if f.mode == "invalid-next" {
				result["nextCursor"] = 123
			}
			if f.mode == "oversized-page" {
				items := make([]interface{}, 101)
				for i := range items {
					items[i] = map[string]string{"uri": fmt.Sprintf("resource://A/item/%d", i), "name": "item"}
				}
				result["resources"] = items
			}
			respond(result, request.ID)
			return
		}
		if principal == "B" && value == "reader-next" {
			if f.mode == "incomplete-reader" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			respond(complete(map[string]interface{}{"resources": []interface{}{cursorResourceMetadata("B")}}), request.ID)
			return
		}
		if principal == "B" && value == f.ownerCursor() && value != "reader-next" {
			switch f.mode {
			case "vulnerable", "empty-cursor", "changed-metadata", "wrong-id", "after-visible":
				item := cursorResourceMetadata("A")
				if f.mode == "changed-metadata" {
					item["description"] = "different description"
				}
				if f.mode == "after-visible" {
					f.mu.Lock()
					f.replaySeen = true
					f.mu.Unlock()
				}
				id := request.ID
				if f.mode == "wrong-id" {
					id = json.RawMessage("9999")
				}
				respond(complete(map[string]interface{}{"resources": []interface{}{item}}), id)
				return
			}
		}
		if principal == "A" && value == "reader-next" && f.mode == "reverse-vulnerable" {
			respond(complete(map[string]interface{}{"resources": []interface{}{cursorResourceMetadata("B")}}), request.ID)
			return
		}
		refuse(-32602, "invalid cursor")
	case "resources/read":
		uri, _ := request.Params["uri"].(string)
		if r.Header.Get("Mcp-Name") != uri {
			http.Error(w, "wrong resource name header", http.StatusBadRequest)
			return
		}
		if uri != "resource://A/private" && uri != "resource://B/private" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		owner := "A"
		if uri == "resource://B/private" {
			owner = "B"
		}
		readerAllowed := f.mode == "no-reader-denial" && principal == "B" && owner == "A"
		ownerBlocked := f.mode == "no-owner-read" && principal == "A" && owner == "A"
		if principal != owner && !readerAllowed || ownerBlocked {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		respond(complete(map[string]interface{}{"contents": []interface{}{
			map[string]string{"uri": uri, "text": "private content for " + owner},
		}}), request.ID)
	default:
		refuse(-32601, "method not found")
	}
}

func TestResourceCursorReplay(t *testing.T) {
	for _, tc := range []struct {
		mode        string
		findings    int
		incomplete  bool
		fingerprint string
	}{
		{"safe", 0, false, ""},
		{"vulnerable", 1, false, "cursor:100"},
		{"empty-cursor", 1, false, "cursor:100"},
		{"reverse-vulnerable", 1, false, "cursor:200"},
		{"changed-metadata", 0, true, ""},
		{"wrong-id", 0, true, ""},
		{"after-visible", 0, true, ""},
		{"unstable-owner", 0, true, ""},
		{"incomplete-reader", 0, true, ""},
		{"no-reader-denial", 0, true, ""},
		{"no-owner-read", 0, true, ""},
		{"no-owner-later", 0, true, ""},
		{"loop-cursor", 0, true, ""},
		{"invalid-next", 0, true, ""},
		{"oversized-page", 0, true, ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			fixture := &resourceCursorFixture{mode: tc.mode}
			server := httptest.NewServer(http.HandlerFunc(fixture.serve))
			defer server.Close()
			exec := mcpattack.NewResourceCursorReplayExecutor(attack.RuleContext{
				ID: "mcp-resource-cursor-replay-001", Name: "MCP resource cursor replay",
				Remediation: "Bind list cursors to the caller.",
			})
			findings, err := exec.Execute(t.Context(), server.URL, attack.Options{TimeoutSeconds: 5,
				Principals: []attack.Principal{{Name: "owner", Token: "A"}, {Name: "reader", Token: "B"}},
			})
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			if tc.findings > 0 {
				if findings[0].FingerprintKey != tc.fingerprint || findings[0].Confidence != attack.ConfirmedExploit ||
					strings.Contains(findings[0].Evidence, "resource://") || strings.Contains(findings[0].Evidence, "owner-next") {
					t.Fatalf("finding leaked resource details or lacked identity: %+v", findings[0])
				}
			}
		})
	}
}

func TestResourceCursorReplayRequiresDistinctPrincipals(t *testing.T) {
	exec := mcpattack.NewResourceCursorReplayExecutor(attack.RuleContext{ID: "mcp-resource-cursor-replay-001"})
	for _, principals := range [][]attack.Principal{
		nil,
		{{Name: "a", Token: "same"}, {Name: "b", Token: "same"}},
	} {
		findings, err := exec.Execute(t.Context(), "http://127.0.0.1:1", attack.Options{Principals: principals})
		if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
			t.Fatalf("findings=%+v err=%v", findings, err)
		}
	}
}
