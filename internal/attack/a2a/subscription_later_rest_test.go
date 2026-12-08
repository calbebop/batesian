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

func laterRESTServer(version, mode string) *httptest.Server {
	type task struct {
		owner  string
		marker string
		update chan struct{}
	}
	var mu sync.Mutex
	tasks := map[string]*task{}
	nextID := 0
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"supportedInterfaces": []any{
				map[string]string{"url": server.URL + "/agent", "protocolBinding": "HTTP+JSON", "protocolVersion": version},
			}})
			return
		}
		prefix := "/agent"
		if version != "1.0" {
			prefix += "/v1"
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, prefix)
		who := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		state := "TASK_STATE_WORKING"
		if version != "1.0" {
			state = "working"
		}
		snapshot := func(id string) map[string]any {
			return map[string]any{"id": id, "contextId": "context-" + id,
				"status": map[string]string{"state": state}}
		}
		if r.Method == http.MethodPost && path == "/message:send" {
			var body struct {
				Message struct {
					TaskID string `json:"taskId"`
					Parts  []struct {
						Text string `json:"text"`
					} `json:"parts"`
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"message"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			id := body.Message.TaskID
			mu.Lock()
			if id == "" {
				nextID++
				id = fmt.Sprintf("rest-later-%d", nextID)
				tasks[id] = &task{owner: who, update: make(chan struct{})}
			} else if entry := tasks[id]; entry == nil || entry.owner != who || mode == "update-denied" {
				mu.Unlock()
				w.WriteHeader(http.StatusForbidden)
				return
			} else {
				if len(body.Message.Parts) > 0 {
					entry.marker = body.Message.Parts[0].Text
				} else if len(body.Message.Content) > 0 {
					entry.marker = body.Message.Content[0].Text
				}
				close(entry.update)
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"task": snapshot(id)})
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/tasks/"), ":subscribe")
		mu.Lock()
		entry := tasks[id]
		mu.Unlock()
		if entry == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && path == "/tasks/"+id {
			if who != entry.owner {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(snapshot(id))
			return
		}
		if r.Method != http.MethodPost || path != "/tasks/"+id+":subscribe" {
			http.NotFound(w, r)
			return
		}
		if who != entry.owner && mode == "bound" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		initial := snapshot(id)
		if who != entry.owner {
			initial = snapshot("unrelated-task")
		}
		writeLaterRESTEvent(w, map[string]any{"task": initial})
		select {
		case <-entry.update:
			mu.Lock()
			marker := entry.marker
			mu.Unlock()
			ownerSuppressed := mode == "owner-no-update" && who == entry.owner
			crossSuppressed := mode == "cross-no-update" && who != entry.owner
			if ownerSuppressed || crossSuppressed {
				return
			}
			updateID, contextID := id, "context-"+id
			if who != entry.owner && mode == "wrong-task" {
				updateID = "unrelated-task"
			}
			if who != entry.owner && mode == "wrong-context" {
				contextID = "unrelated-context"
			}
			writeLaterRESTEvent(w, map[string]any{"statusUpdate": map[string]any{
				"taskId": updateID, "contextId": contextID,
				"status": map[string]any{"state": state, "message": map[string]any{
					"parts": []any{map[string]string{"text": marker}},
				}},
			}})
		case <-r.Context().Done():
		}
	}))
	return server
}

func writeLaterRESTEvent(w http.ResponseWriter, value any) {
	payload, _ := json.Marshal(value)
	_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func TestSubscriptionLaterRESTEvent(t *testing.T) {
	for _, version := range []string{"1.0", "0.3.0"} {
		for _, tc := range []struct {
			mode         string
			findings     int
			inconclusive bool
		}{
			{"leak", 1, false},
			{"bound", 0, false},
			{"cross-no-update", 0, true},
			{"owner-no-update", 0, true},
			{"wrong-task", 0, true},
			{"wrong-context", 0, true},
			{"update-denied", 0, true},
		} {
			t.Run(version+"-"+tc.mode, func(t *testing.T) {
				server := laterRESTServer(version, tc.mode)
				defer server.Close()
				rule := attack.RuleContext{ID: "a2a-subscription-scope-001", Name: "A2A Subscription Scope",
					Severity: "high", Remediation: "Authorize subscription requests."}
				findings, err := a2a.NewSubscriptionScopeExecutor(rule).Execute(t.Context(), server.URL,
					attack.Options{TimeoutSeconds: 1, Principals: pushPrincipals()})
				if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive {
					t.Fatalf("findings=%+v err=%v", findings, err)
				}
				if tc.findings != 0 && (findings[0].Confidence != attack.RiskIndicator ||
					!strings.Contains(findings[0].Evidence, "marked later event")) {
					t.Fatalf("finding=%+v", findings[0])
				}
			})
		}
	}
}
