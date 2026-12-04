package a2a_test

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
	"github.com/calbebop/batesian/internal/attack/a2a"
)

func laterSubscriptionServer(mode string) *httptest.Server {
	type task struct {
		owner  string
		marker string
		update chan struct{}
	}
	var mu sync.Mutex
	tasks := map[string]*task{}
	nextID := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Params struct {
				ID      string `json:"id"`
				Message struct {
					TaskID string `json:"taskId"`
					Parts  []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"message"`
			} `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		who := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if request.Method != "SendMessage" && request.Method != "GetTask" && request.Method != "SubscribeToTask" {
			writeLaterRPC(w, request.ID, nil, -32601)
			return
		}
		if request.Method == "SendMessage" && request.Params.Message.TaskID == "" {
			mu.Lock()
			nextID++
			id := fmt.Sprintf("task-later-%d", nextID)
			tasks[id] = &task{owner: who, update: make(chan struct{})}
			mu.Unlock()
			writeLaterRPC(w, request.ID, map[string]any{"task": laterTask(id)}, 0)
			return
		}
		id := request.Params.ID
		if request.Method == "SendMessage" {
			id = request.Params.Message.TaskID
		}
		mu.Lock()
		entry := tasks[id]
		mu.Unlock()
		if entry == nil || who == "" {
			writeLaterRPC(w, request.ID, nil, -32001)
			return
		}
		switch request.Method {
		case "GetTask":
			if who != entry.owner {
				writeLaterRPC(w, request.ID, nil, -32001)
				return
			}
			writeLaterRPC(w, request.ID, laterTask(id), 0)
		case "SendMessage":
			if who != entry.owner || mode == "update-denied" || len(request.Params.Message.Parts) == 0 {
				writeLaterRPC(w, request.ID, nil, -32001)
				return
			}
			mu.Lock()
			entry.marker = request.Params.Message.Parts[0].Text
			close(entry.update)
			mu.Unlock()
			writeLaterRPC(w, request.ID, map[string]any{"task": laterTask(id)}, 0)
		case "SubscribeToTask":
			if who != entry.owner && mode == "bound" {
				writeLaterRPC(w, request.ID, nil, -32001)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			initial := laterTask(id)
			if who != entry.owner {
				initial = laterTask("unrelated-task")
			}
			writeLaterEvent(w, request.ID, map[string]any{"task": initial})
			if !strings.HasPrefix(request.ID, "batesian-later-") {
				return
			}
			select {
			case <-entry.update:
				mu.Lock()
				marker := entry.marker
				mu.Unlock()
				if mode == "flood" && who != entry.owner {
					for i := 0; i < 40; i++ {
						writeLaterEvent(w, request.ID, map[string]any{"statusUpdate": map[string]any{
							"taskId": id, "contextId": "private-context",
							"status": map[string]any{"state": "working", "message": map[string]any{
								"parts": []any{map[string]string{"text": "unrelated update"}},
							}},
						}})
					}
				}
				ownerSuppressed := mode == "owner-no-update" && who == entry.owner
				crossSuppressed := mode == "cross-no-update" && who != entry.owner
				if ownerSuppressed || crossSuppressed {
					return
				}
				updateID, contextID := id, "private-context"
				if who != entry.owner && mode == "wrong-task" {
					updateID = "unrelated-task"
				}
				if who != entry.owner && mode == "wrong-context" {
					contextID = "unrelated-context"
				}
				writeLaterEvent(w, request.ID, map[string]any{"statusUpdate": map[string]any{
					"taskId": updateID, "contextId": contextID,
					"status": map[string]any{"state": "working", "message": map[string]any{
						"parts": []any{map[string]string{"text": marker}},
					}},
				}})
			case <-r.Context().Done():
			}
		}
	}))
}

func laterTask(id string) map[string]any {
	return map[string]any{"id": id, "contextId": "private-context", "status": map[string]string{"state": "working"}}
}

func writeLaterRPC(w http.ResponseWriter, id string, value any, code int) {
	w.Header().Set("Content-Type", "application/json")
	if code != 0 {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id,
			"error": map[string]any{"code": code, "message": "Task not found"}})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": value})
}

func writeLaterEvent(w http.ResponseWriter, id string, value any) {
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": value})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func TestSubscriptionLaterEvent(t *testing.T) {
	for _, tc := range []struct {
		mode         string
		findings     int
		inconclusive bool
	}{
		{"leak", 1, true},
		{"bound", 0, false},
		{"cross-no-update", 0, true},
		{"owner-no-update", 0, true},
		{"wrong-task", 0, true},
		{"wrong-context", 0, true},
		{"flood", 0, true},
		{"update-denied", 0, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			server := laterSubscriptionServer(tc.mode)
			defer server.Close()
			rule := attack.RuleContext{ID: "a2a-subscription-scope-001", Name: "A2A Subscription Scope",
				Severity: "high", Remediation: "Authorize subscription requests."}
			findings, err := a2a.NewSubscriptionScopeExecutor(rule).Execute(t.Context(), server.URL,
				attack.Options{TimeoutSeconds: 1, Principals: pushPrincipals()})
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			if tc.findings != 0 && (findings[0].Confidence != attack.RiskIndicator ||
				!strings.Contains(findings[0].Evidence, "marked later event") ||
				strings.Contains(findings[0].Evidence, "batesian-later-update-")) {
				t.Fatalf("finding=%+v", findings[0])
			}
		})
	}
}
