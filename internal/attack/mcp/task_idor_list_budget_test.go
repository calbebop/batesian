package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestTaskIDORListCumulativeByteBudget(t *testing.T) {
	first := `{"jsonrpc":"2.0","id":6,"result":{"tasks":[{"taskId":"owner"}],"nextCursor":"next"}}`
	second := `{"jsonrpc":"2.0","id":7,"result":{"tasks":[{"taskId":"other"}]}}`
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer reader" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if req.Params.Cursor == "next" {
			_, _ = w.Write([]byte(second))
			return
		}
		_, _ = w.Write([]byte(first))
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	session := mcpSession{Endpoint: srv.URL, ProtocolVersion: "2025-11-25"}
	principal := taskPrincipal{token: "reader"}
	executor := &TaskIDORExecutor{}
	limited := listInventoryBudget{maxBytes: len(first) + len(second) - 1, maxItems: 10}
	ids, verdict := executor.listTasksBudget(t.Context(), client, session, principal, &limited)
	if verdict != probeInconclusive || len(ids) != 1 || ids[0] != "owner" || limited.usedBytes != len(first) {
		t.Fatalf("over-budget list = %v, ids = %v, budget = %+v", verdict, ids, limited)
	}
	allowed := listInventoryBudget{maxBytes: len(first) + len(second), maxItems: 10}
	ids, verdict = executor.listTasksBudget(t.Context(), client, session, principal, &allowed)
	if verdict != probeAnswered || len(ids) != 2 || ids[0] != "owner" || ids[1] != "other" || requests.Load() != 4 {
		t.Fatalf("within-budget list = %v, ids = %v, requests = %d", verdict, ids, requests.Load())
	}
}

func TestTaskIDORListItemBudget(t *testing.T) {
	const body = `{"jsonrpc":"2.0","id":6,"result":{"tasks":[{"taskId":"first"},{"taskId":"owner"}]}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	executor := &TaskIDORExecutor{}
	limited := listInventoryBudget{maxBytes: 1024, maxItems: 1}
	ids, verdict := executor.listTasksBudget(t.Context(), client, mcpSession{Endpoint: srv.URL}, taskPrincipal{}, &limited)
	if verdict != probeInconclusive || len(ids) != 1 || ids[0] != "first" {
		t.Fatalf("over-budget list = %v, ids = %v", verdict, ids)
	}
}
