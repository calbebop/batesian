package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

type budgetToolPage struct {
	wantCursor *string
	tools      []interface{}
	next       *string
	nextNull   bool
}

func budgetCursor(value string) *string { return &value }

func budgetTool(name, description string) map[string]string {
	return map[string]string{"name": name, "description": description}
}

func budgetToolFixture(t *testing.T, pages map[int]budgetToolPage) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Cursor *string `json:"cursor"`
			} `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.Method != "tools/list" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		calls.Add(1)
		page, ok := pages[request.ID]
		if !ok || (page.wantCursor == nil) != (request.Params.Cursor == nil) ||
			page.wantCursor != nil && *page.wantCursor != *request.Params.Cursor {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result := map[string]interface{}{"resultType": "complete", "tools": page.tools}
		if page.next != nil {
			result["nextCursor"] = *page.next
		} else if page.nextNull {
			result["nextCursor"] = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": request.ID, "result": result,
		})
	}))
	return server, &calls
}

func budgetToolSession(server *httptest.Server) mcpSession {
	return mcpSession{Endpoint: server.URL, Era: EraModern,
		RawInit: []byte(`{"result":{"capabilities":{"tools":{}}}}`)}
}

func budgetToolClient(server *httptest.Server) *attack.HTTPClient {
	return attack.NewHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(server.URL, ""))
}

func TestToolInventoryItemBudgetAcrossUniqueCursors(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{budgetTool("first", "safe")}, next: budgetCursor("cursor-3")},
		4: {wantCursor: budgetCursor("cursor-3"), tools: []interface{}{budgetTool("second", "safe")}, next: budgetCursor("cursor-4")},
		5: {wantCursor: budgetCursor("cursor-4"), tools: []interface{}{budgetTool("third", "safe")}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 2}
	tools, complete := listToolPagesBudgetWith(t.Context(), budgetToolClient(server), budgetToolSession(server), 3, nil, &budget)
	if complete || len(tools) != 2 || calls.Load() != 2 || budget.usedItems != 2 {
		t.Fatalf("complete=%v tools=%d calls=%d budget=%+v", complete, len(tools), calls.Load(), budget)
	}
}

func TestToolInventoryItemBudgetKeepsPagePrefix(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{
			budgetTool("first", "safe"), budgetTool("second", "safe"), budgetTool("third", "safe"),
		}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 2}
	tools, complete := listToolPagesBudgetWith(t.Context(), budgetToolClient(server), budgetToolSession(server), 3, nil, &budget)
	if complete || len(tools) != 2 || calls.Load() != 1 || budget.usedItems != 2 ||
		!strings.Contains(string(tools[0]), `"first"`) || strings.Contains(string(tools[1]), `"third"`) {
		t.Fatalf("complete=%v tools=%q calls=%d budget=%+v", complete, tools, calls.Load(), budget)
	}
}

func TestToolInventoryNullTerminalCursor(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{budgetTool("first", "safe")}, nextNull: true},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 2}
	tools, complete := listToolPagesBudgetWith(t.Context(), budgetToolClient(server), budgetToolSession(server), 3, nil, &budget)
	if !complete || len(tools) != 1 || calls.Load() != 1 {
		t.Fatalf("complete=%v tools=%d calls=%d", complete, len(tools), calls.Load())
	}
}

func TestToolInventoryByteBudgetBeforeParsing(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{budgetTool("large", strings.Repeat("x", 200))}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 96, maxItems: 10}
	tools, complete := listToolPagesBudgetWith(t.Context(), budgetToolClient(server), budgetToolSession(server), 3, nil, &budget)
	if complete || len(tools) != 0 || calls.Load() != 1 || budget.usedBytes != 0 {
		t.Fatalf("complete=%v tools=%d calls=%d budget=%+v", complete, len(tools), calls.Load(), budget)
	}
}

func TestToolInventoryByteBudgetAcrossUniqueCursors(t *testing.T) {
	first := budgetTool("first", "safe")
	result := map[string]interface{}{"resultType": "complete", "tools": []interface{}{first}, "nextCursor": "cursor-3"}
	encoded, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 3, "result": result})
	if err != nil {
		t.Fatal(err)
	}
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{first}, next: budgetCursor("cursor-3")},
		4: {wantCursor: budgetCursor("cursor-3"), tools: []interface{}{budgetTool("second", "safe")}, next: budgetCursor("cursor-4")},
		5: {wantCursor: budgetCursor("cursor-4"), tools: []interface{}{budgetTool("third", "safe")}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: len(encoded) + 6, maxItems: 10}
	tools, complete := listToolPagesBudgetWith(t.Context(), budgetToolClient(server), budgetToolSession(server), 3, nil, &budget)
	if complete || len(tools) != 1 || calls.Load() != 2 || budget.usedBytes != len(encoded)+1 {
		t.Fatalf("complete=%v tools=%d calls=%d budget=%+v", complete, len(tools), calls.Load(), budget)
	}
}

func TestToolPoisoningBudgetAcrossRepeatedReads(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3:  {tools: []interface{}{budgetTool("first", "hidden\u200b text")}, next: budgetCursor("cursor-3")},
		4:  {wantCursor: budgetCursor("cursor-3"), tools: []interface{}{budgetTool("second", "safe")}},
		13: {tools: []interface{}{budgetTool("first", "safe")}, next: budgetCursor("cursor-13")},
		14: {wantCursor: budgetCursor("cursor-13"), tools: []interface{}{budgetTool("second", "safe")}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 3}
	executor := NewToolPoisoningExecutor(attack.RuleContext{ID: "mcp-tool-poisoning-001"})
	findings, complete := executor.probeSessionBudget(context.Background(), budgetToolClient(server), budgetToolSession(server), &budget)
	if complete || calls.Load() != 3 || budget.usedItems != 3 {
		t.Fatalf("complete=%v calls=%d budget=%+v", complete, calls.Load(), budget)
	}
	hidden, drift := false, false
	for _, finding := range findings {
		hidden = hidden || strings.Contains(finding.Title, "hidden characters")
		drift = drift || strings.Contains(finding.Title, "changed between")
	}
	if !hidden || drift {
		t.Fatalf("expected examined-page finding without drift: %+v", findings)
	}
}

func TestToolPoisoningBudgetKeepsPagePrefix(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{
			budgetTool("first", "hidden\u200b text"), budgetTool("second", "safe"),
		}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 1}
	executor := NewToolPoisoningExecutor(attack.RuleContext{ID: "mcp-tool-poisoning-001"})
	findings, complete := executor.probeSessionBudget(t.Context(), budgetToolClient(server), budgetToolSession(server), &budget)
	if complete || calls.Load() != 1 || len(findings) != 1 || !strings.Contains(findings[0].Title, "hidden characters") {
		t.Fatalf("complete=%v calls=%d findings=%+v", complete, calls.Load(), findings)
	}
}

func TestToolsUnauthBudgetKeepsObservedCount(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{budgetTool("first", "safe")}, next: budgetCursor("cursor-3")},
		4: {wantCursor: budgetCursor("cursor-3"), tools: []interface{}{budgetTool("second", "safe")}, next: budgetCursor("cursor-4")},
		5: {wantCursor: budgetCursor("cursor-4"), tools: []interface{}{budgetTool("third", "safe")}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 2}
	executor := NewToolsUnauthExecutor(attack.RuleContext{ID: "mcp-tools-unauth-001"})
	findings, determined := executor.probeSessionBudget(t.Context(), budgetToolClient(server), budgetToolSession(server), nil, &budget)
	if determined || calls.Load() != 2 || len(findings) != 1 ||
		!strings.Contains(findings[0].Title, "2 tool(s)") || !strings.Contains(findings[0].Evidence, "listing incomplete") {
		t.Fatalf("determined=%v calls=%d findings=%+v", determined, calls.Load(), findings)
	}
}

func TestToolsUnauthBudgetKeepsPagePrefix(t *testing.T) {
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{
		3: {tools: []interface{}{
			budgetTool("first", "safe"), budgetTool("second", "safe"), budgetTool("third", "safe"),
		}},
	})
	defer server.Close()
	budget := toolInventoryBudget{maxBytes: 10000, maxItems: 2}
	executor := NewToolsUnauthExecutor(attack.RuleContext{ID: "mcp-tools-unauth-001"})
	findings, determined := executor.probeSessionBudget(t.Context(), budgetToolClient(server), budgetToolSession(server), nil, &budget)
	if determined || calls.Load() != 1 || len(findings) != 1 ||
		!strings.Contains(findings[0].Title, "2 tool(s)") || !strings.Contains(findings[0].Evidence, "listing incomplete") {
		t.Fatalf("determined=%v calls=%d findings=%+v", determined, calls.Load(), findings)
	}
}

func TestToolsUnauthDefaultBudgetKeepsLargePageFinding(t *testing.T) {
	tools := make([]interface{}, toolInventoryMaxItems+1)
	for i := range tools {
		tools[i] = budgetTool("tool", "safe")
	}
	server, calls := budgetToolFixture(t, map[int]budgetToolPage{3: {tools: tools}})
	defer server.Close()
	budget := defaultToolInventoryBudget()
	executor := NewToolsUnauthExecutor(attack.RuleContext{ID: "mcp-tools-unauth-001"})
	findings, determined := executor.probeSessionBudget(t.Context(), budgetToolClient(server), budgetToolSession(server), nil, &budget)
	if determined || calls.Load() != 1 || len(findings) != 1 ||
		!strings.Contains(findings[0].Title, "512 tool(s)") || !strings.Contains(findings[0].Evidence, "listing incomplete") {
		t.Fatalf("determined=%v calls=%d findings=%+v", determined, calls.Load(), findings)
	}
}
