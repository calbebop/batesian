package a2a

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestJSONRPCPushConfigListItemBudget(t *testing.T) {
	const callback = "https://example.com/callback"
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"configs":[{"taskId":"task","id":"other","url":%q},{"taskId":"task","id":"target","url":%q}]}}`,
			req.ID, callback, callback)
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	executor := &PushLifecycleExecutor{}
	set := pushSet{v1: true, id: "target"}
	limited := listBudget{maxBytes: 1024, maxItems: 1}
	result := executor.listConfigsBudget(t.Context(), client, srv.URL, nil, "task", set, callback, "probe", &limited)
	if result != (listAccess{}) {
		t.Fatalf("over-budget list = %+v, want inconclusive", result)
	}
	allowed := listBudget{maxBytes: 1024, maxItems: 2}
	result = executor.listConfigsBudget(t.Context(), client, srv.URL, nil, "task", set, callback, "probe", &allowed)
	if !result.found || requests.Load() != 2 {
		t.Fatalf("within-budget list = %+v, requests = %d; want marker", result, requests.Load())
	}
}

func TestJSONRPCPushConfigListFinalPageWithoutCursor(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var req struct {
			ID     string `json:"id"`
			Params struct {
				PageToken string `json:"pageToken"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		result := `{"configs":[],"nextPageToken":"next"}`
		if req.Params.PageToken == "next" {
			result = `{"configs":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":%s}`, req.ID, result)
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	budget := listBudget{maxBytes: 1024, maxItems: 10}
	result := (&PushLifecycleExecutor{}).listConfigsBudget(t.Context(), client, srv.URL, nil,
		"task", pushSet{v1: true, id: "target"}, "https://example.com/callback", "probe", &budget)
	if !result.complete || requests.Load() != 2 {
		t.Fatalf("listing = %+v, requests = %d; want complete after two pages", result, requests.Load())
	}
}

func TestRESTPushConfigListCumulativeByteBudget(t *testing.T) {
	const callback = "https://example.com/callback"
	first := `{"configs":[],"nextPageToken":"next"}`
	second := `{"configs":[{"taskId":"task","id":"target","url":"` + callback + `"}]}`
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") == "next" {
			_, _ = w.Write([]byte(second))
			return
		}
		_, _ = w.Write([]byte(first))
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	executor := &PushLifecycleExecutor{}
	limited := listBudget{maxBytes: len(first) + len(second) - 1, maxItems: 10}
	result := executor.listRESTConfigsBudget(t.Context(), client, srv.URL, nil, "task", "target", callback, "1.0", &limited)
	if result != (listAccess{}) || limited.usedBytes != len(first) {
		t.Fatalf("over-budget list = %+v, budget = %+v; want inconclusive", result, limited)
	}
	allowed := listBudget{maxBytes: len(first) + len(second), maxItems: 10}
	result = executor.listRESTConfigsBudget(t.Context(), client, srv.URL, nil, "task", "target", callback, "1.0", &allowed)
	if !result.found || requests.Load() != 4 {
		t.Fatalf("within-budget list = %+v, requests = %d; want marker", result, requests.Load())
	}
}
