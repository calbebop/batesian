package a2a

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestJSONRPCTaskListItemBudget(t *testing.T) {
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
		id, next := "first", "next"
		if req.Params.PageToken == "next" {
			id, next = "target", ""
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%q,"result":{"tasks":[{"id":%q}],"nextPageToken":%q}}`, req.ID, id, next)
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	budget := taskListBudget{maxBytes: 1024, maxItems: 1}
	listing := listJSONRPCTasksBudget(t.Context(), client, srv.URL, nil, "r", "target", "p", false, &budget)
	if listing.outcome != listIncomplete || len(listing.ids) != 0 || requests.Load() != 1 {
		t.Fatalf("listing = %+v, requests = %d; want incomplete after one page", listing, requests.Load())
	}
}

func TestJSONRPCTaskListReadLimitStopsFallback(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(strings.Repeat("x", 128)))
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	budget := taskListBudget{maxBytes: 64, maxItems: 10}
	listing := listJSONRPCTasksBudget(t.Context(), client, srv.URL, nil, "r", "target", "p", true, &budget)
	if listing.outcome != listIncomplete || requests.Load() != 1 {
		t.Fatalf("listing = %+v, requests = %d; want incomplete without fallback", listing, requests.Load())
	}
}

func TestRESTTaskListCumulativeByteBudget(t *testing.T) {
	first := `{"tasks":[{"id":"first"}],"nextPageToken":"next"}`
	second := `{"tasks":[{"id":"target"}],"nextPageToken":""}`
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
	budget := taskListBudget{maxBytes: len(first) + len(second) - 1, maxItems: 10}
	executor := &TaskEnumerationExecutor{}
	ids, outcome := executor.listRESTTasksBudget(t.Context(), client, srv.URL, nil, "target", &budget)
	if outcome != listIncomplete || len(ids) != 0 || requests.Load() != 2 {
		t.Fatalf("outcome = %v, ids = %v, requests = %d; want incomplete after two pages", outcome, ids, requests.Load())
	}
	if budget.usedBytes != len(first) || budget.remainingBytes() != int64(len(second)-1) {
		t.Fatalf("budget after first page = %+v", budget)
	}
}
