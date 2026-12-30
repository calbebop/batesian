package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func limitedListFixture(t *testing.T, method, field string, items []interface{}) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Method != method {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": request.ID,
			"result": map[string]interface{}{"resultType": "complete", field: items},
		})
	}))
	return server, &calls
}

func TestAnonymousListBudgetsKeepObservedFindingsIncomplete(t *testing.T) {
	cases := []struct {
		name, method, field string
		items               []interface{}
		probe               func(*httptest.Server, *listInventoryBudget) ([]attack.Finding, bool)
	}{
		{"resources", "resources/list", "resources", []interface{}{
			map[string]string{"uri": "config://first"}, map[string]string{"uri": "config://second"},
		}, func(s *httptest.Server, b *listInventoryBudget) ([]attack.Finding, bool) {
			e := NewResourcesUnauthExecutor(attack.RuleContext{ID: "mcp-resources-unauth-001"})
			return e.probeSessionBudget(t.Context(), budgetToolClient(s), mcpSession{Endpoint: s.URL, Era: EraModern}, b)
		}},
		{"prompts", "prompts/list", "prompts", []interface{}{
			map[string]string{"name": "first"}, map[string]string{"name": "second"},
		}, func(s *httptest.Server, b *listInventoryBudget) ([]attack.Finding, bool) {
			e := NewPromptUnauthExecutor(attack.RuleContext{ID: "mcp-prompt-unauth-001"})
			return e.probeSessionBudget(t.Context(), budgetToolClient(s), mcpSession{Endpoint: s.URL, Era: EraModern}, b)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, calls := limitedListFixture(t, tc.method, tc.field, tc.items)
			defer server.Close()
			budget := listInventoryBudget{maxBytes: 10000, maxItems: 1}
			findings, determined := tc.probe(server, &budget)
			if determined || len(findings) == 0 || calls.Load() != 1 || budget.usedItems != 1 ||
				!strings.Contains(findings[0].Evidence, "listing incomplete") {
				t.Fatalf("determined=%t findings=%d calls=%d budget=%+v", determined, len(findings), calls.Load(), budget)
			}
		})
	}
}

func TestCompletionListBudgetKeepsObservedPrefix(t *testing.T) {
	server, calls := limitedListFixture(t, "prompts/list", "prompts", []interface{}{
		map[string]string{"name": "first"}, map[string]string{"name": "second"},
	})
	defer server.Close()
	budget := listInventoryBudget{maxBytes: 10000, maxItems: 1}
	nextID := 3
	items, verdict := completionListItemsBudget(t.Context(), budgetToolClient(server),
		mcpSession{Endpoint: server.URL, Era: EraModern}, &nextID, "prompts/list", "prompts", &budget)
	if verdict != completionDiscoveryIncomplete || len(items) != 1 || calls.Load() != 1 {
		t.Fatalf("verdict=%v items=%d calls=%d", verdict, len(items), calls.Load())
	}
}

func TestResourceListByteBudgetKeepsFirstPageFinding(t *testing.T) {
	page := func(id int, cursor string) []byte {
		result := map[string]interface{}{
			"resultType": "complete", "resources": []interface{}{map[string]string{"uri": "config://first"}},
		}
		if cursor != "" {
			result["nextCursor"] = cursor
		}
		body, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	first, second := page(3, "next"), page(4, "")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Method string `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.Method != "resources/list" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if calls.Add(1) == 1 {
			_, _ = w.Write(first)
		} else {
			_, _ = w.Write(second)
		}
	}))
	defer server.Close()
	budget := listInventoryBudget{maxBytes: len(first) + len(second) - 1, maxItems: 10}
	e := NewResourcesUnauthExecutor(attack.RuleContext{ID: "mcp-resources-unauth-001"})
	findings, determined := e.probeSessionBudget(t.Context(), budgetToolClient(server),
		mcpSession{Endpoint: server.URL, Era: EraModern}, &budget)
	if determined || len(findings) == 0 || calls.Load() != 2 || budget.usedItems != 1 ||
		!strings.Contains(findings[0].Evidence, "listing incomplete") {
		t.Fatalf("determined=%t findings=%d calls=%d budget=%+v", determined, len(findings), calls.Load(), budget)
	}
}
