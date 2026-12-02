package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/attack/a2a"
)

func restReadAgent(t *testing.T, mode string, legacy, dual bool) (*httptest.Server, *[]string, *sync.Mutex) {
	t.Helper()
	sendPath, taskPath := "/agent/message:send", "/agent/tasks/"
	if legacy {
		sendPath, taskPath = "/agent/v1/message:send", "/agent/v1/tasks/"
	}
	taskID := "rest-owner-task"
	if mode == "escaped-id" {
		taskID = "task/a?b"
	}
	var mu sync.Mutex
	var marker string
	var reads []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			baseURL := "http://" + r.Host + "/agent"
			if mode == "off-origin" {
				baseURL = "http://untrusted.invalid/agent"
			}
			card := map[string]interface{}{"protocolVersion": "1.0", "supportedInterfaces": []interface{}{
				map[string]string{"protocolBinding": "HTTP+JSON", "url": baseURL},
			}}
			if mode == "first-rest-base-unavailable" {
				card["supportedInterfaces"] = []interface{}{
					map[string]string{"protocolBinding": "HTTP+JSON", "url": "http://" + r.Host + "/unavailable"},
					map[string]string{"protocolBinding": "HTTP+JSON", "url": baseURL},
				}
			}
			if dual {
				card["supportedInterfaces"] = []interface{}{
					map[string]string{"protocolBinding": "JSONRPC", "url": "http://" + r.Host + "/"},
					map[string]string{"protocolBinding": "HTTP+JSON", "url": baseURL},
				}
			}
			if legacy {
				card = map[string]interface{}{"protocolVersion": "0.3.0", "preferredTransport": "HTTP+JSON", "url": baseURL}
			}
			writeJSON(w, card)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/unavailable/") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if dual && r.Method == http.MethodPost && r.URL.Path == "/" {
			method, id := decodeRPC(r)
			switch method {
			case "SendMessage", "message/send":
				if hasOwnerAuth(r) {
					taskResult(w, id, "rpc-owner-task", "rpc-context")
				} else {
					rpcErr(w, id, -32600, "authentication required")
				}
			case "GetTask", "tasks/get":
				if mode == "dual-rpc-read-error" || mode == "dual-rpc-read-error-leak" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				rpcErr(w, id, -32001, "Task not found")
			default:
				rpcErr(w, id, -32601, "Method not found")
			}
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == sendPath {
			if mode == "no-send" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var body struct {
				Message struct {
					Role  string `json:"role"`
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"message"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Message.Role != "ROLE_USER" ||
				(legacy && (len(body.Message.Content) == 0 || len(body.Message.Parts) != 0)) ||
				(!legacy && (len(body.Message.Parts) == 0 || len(body.Message.Content) != 0)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			text := ""
			if legacy {
				text = body.Message.Content[0].Text
			} else {
				text = body.Message.Parts[0].Text
			}
			if !hasOwnerAuth(r) {
				if mode == "anon-send-503-auth-body" {
					w.WriteHeader(http.StatusServiceUnavailable)
					writeJSON(w, map[string]interface{}{"error": map[string]string{"message": "authentication required"}})
					return
				}
				if mode != "open" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				writeJSON(w, map[string]interface{}{"task": map[string]interface{}{
					"id": "anon-task", "status": map[string]string{"state": "submitted"},
				}})
				return
			}
			mu.Lock()
			marker = text
			mu.Unlock()
			if mode == "message-only" {
				writeJSON(w, map[string]interface{}{"message": map[string]string{"messageId": "reply"}})
				return
			}
			task := map[string]interface{}{"id": taskID}
			if mode != "id-only" {
				task["status"] = map[string]string{"state": "submitted"}
			}
			writeJSON(w, map[string]interface{}{"task": task})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.EscapedPath(), taskPath) {
			field := "parts"
			if legacy {
				field = "content"
			}
			mu.Lock()
			reads = append(reads, r.Header.Get("Authorization"))
			text := marker + " server-private-canary"
			mu.Unlock()
			if mode == "escaped-id" && r.URL.EscapedPath() != taskPath+"task%2Fa%3Fb" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Query().Get("historyLength") != "10" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !hasOwnerAuth(r) {
				switch mode {
				case "scoped", "dual-rpc-read-error", "anon-send-503-auth-body":
					w.WriteHeader(http.StatusUnauthorized)
					return
				case "redacted":
					writeJSON(w, map[string]interface{}{"id": taskID, "status": map[string]string{"state": "working"}, "history": []interface{}{}})
					return
				case "unrelated":
					writeJSON(w, map[string]interface{}{"id": "other-task", "status": map[string]string{"state": "working"}, "history": []interface{}{
						map[string]interface{}{field: []interface{}{map[string]string{"text": text}}},
					}})
					return
				case "failed-read":
					w.WriteHeader(http.StatusInternalServerError)
					return
				case "non-json":
					_, _ = w.Write([]byte("login"))
					return
				case "method-not-allowed":
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				case "error-body":
					writeJSON(w, map[string]interface{}{"error": map[string]string{"message": "Task unavailable"}})
					return
				}
			}
			if mode == "owner-blind" {
				writeJSON(w, map[string]interface{}{"id": taskID, "status": map[string]string{"state": "working"}, "history": []interface{}{}})
				return
			}
			writeJSON(w, map[string]interface{}{"id": taskID, "status": map[string]string{"state": "working"}, "history": []interface{}{
				map[string]interface{}{field: []interface{}{map[string]string{"text": text}}},
			}})
			return
		}
		http.NotFound(w, r)
	}))
	return srv, &reads, &mu
}

func TestTaskIDOR_RESTTaskRead(t *testing.T) {
	tests := []struct {
		name, mode   string
		legacy, dual bool
		finding      bool
		inconclusive bool
	}{
		{"REST-only leak", "leak", false, false, true, false},
		{"later REST base leaks after first fails", "first-rest-base-unavailable", false, false, true, true},
		{"legacy REST-only leak", "leak", true, false, true, false},
		{"legacy REST redacted", "redacted", true, false, false, true},
		{"legacy REST unrelated", "unrelated", true, false, false, true},
		{"dual binding REST leak", "leak", false, true, true, false},
		{"dual binding RPC read failed but REST leaked", "dual-rpc-read-error-leak", false, true, true, true},
		{"dual binding RPC read failed", "dual-rpc-read-error", false, true, false, true},
		{"off-origin card pinned", "off-origin", false, false, true, false},
		{"task ID escaped", "escaped-id", false, false, true, false},
		{"anonymous read denied", "scoped", false, false, false, false},
		{"anonymous creation service error", "anon-send-503-auth-body", false, false, false, true},
		{"open creation", "open", false, false, false, false},
		{"redacted task", "redacted", false, false, false, true},
		{"unrelated task", "unrelated", false, false, false, true},
		{"owner cannot see marker", "owner-blind", false, false, false, true},
		{"anonymous read failed", "failed-read", false, false, false, true},
		{"anonymous read is not JSON", "non-json", false, false, false, true},
		{"anonymous read returned method error", "method-not-allowed", false, false, false, true},
		{"anonymous read returned JSON error", "error-body", false, false, false, true},
		{"task creation absent", "no-send", false, false, false, true},
		{"ID-only creation reply", "id-only", false, false, false, true},
		{"creation returned message", "message-only", false, false, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, reads, mu := restReadAgent(t, tc.mode, tc.legacy, tc.dual)
			defer srv.Close()
			findings, err := a2a.NewTaskIDORExecutor(attack.RuleContext{ID: "a2a-task-idor-001"}).
				Execute(context.Background(), srv.URL, idorOpts())
			if errors.Is(err, attack.ErrInconclusive) != tc.inconclusive {
				t.Fatalf("findings=%+v err=%v; want inconclusive=%t", findings, err, tc.inconclusive)
			}
			if !tc.inconclusive && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantFindings := 0
			if tc.finding {
				wantFindings = 1
			}
			if len(findings) != wantFindings {
				t.Fatalf("findings=%+v; want %d", findings, wantFindings)
			}
			if tc.finding {
				if findings[0].Severity != "medium" || findings[0].Confidence != attack.RiskIndicator {
					t.Fatalf("task visibility must be a medium indicator: %+v", findings[0])
				}
				if !strings.Contains(findings[0].TargetURL, "/agent/") ||
					!strings.Contains(findings[0].Evidence, "probe text: matched") {
					t.Fatalf("finding lacks REST task evidence: %+v", findings[0])
				}
				if strings.Contains(findings[0].Description+findings[0].Evidence+findings[0].TargetURL, "rest-owner-task") ||
					strings.Contains(findings[0].Description+findings[0].Evidence+findings[0].TargetURL, "batesian idor probe") {
					t.Fatalf("finding leaked a task handle or probe text: %+v", findings[0])
				}
				if tc.mode == "escaped-id" && strings.Contains(findings[0].TargetURL, "task%2Fa%3Fb") {
					t.Fatalf("finding URL includes the escaped task handle: %q", findings[0].TargetURL)
				}
				if strings.Contains(findings[0].Description+findings[0].Evidence, "server-private-canary") ||
					!strings.Contains(findings[0].Evidence, "matched task content omitted") {
					t.Fatalf("REST task response leaked into finding: %+v", findings[0])
				}
			}
			mu.Lock()
			gotReads := append([]string(nil), (*reads)...)
			mu.Unlock()
			if tc.finding && len(gotReads) < 2 {
				t.Fatalf("owner and anonymous reads were not both exercised: %v", gotReads)
			}
			if tc.mode == "id-only" && len(gotReads) != 0 {
				t.Fatalf("ID-only reply triggered task reads: %v", gotReads)
			}
		})
	}
}

func TestTaskIDOR_BindingOutcomes(t *testing.T) {
	srv, _, _ := restReadAgent(t, "leak", false, true)
	defer srv.Close()
	state := &attack.BindingState{}
	opts := idorOpts()
	opts.BindingState = state
	findings, err := a2a.NewTaskIDORExecutor(attack.RuleContext{ID: "a2a-task-idor-001"}).
		Execute(context.Background(), srv.URL, opts)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	outcomes := state.Snapshot()
	if len(outcomes) != 2 || outcomes[0].Binding != "JSONRPC" || outcomes[0].Status != attack.BindingTested ||
		outcomes[1].Binding != "HTTP+JSON" || outcomes[1].Status != attack.BindingTested {
		t.Fatalf("binding outcomes=%+v", outcomes)
	}
}

func TestTaskIDOR_ReportsRESTWithoutOwnerCredential(t *testing.T) {
	srv, _, _ := restReadAgent(t, "leak", false, false)
	defer srv.Close()
	state := &attack.BindingState{}
	_, _ = a2a.NewTaskIDORExecutor(attack.RuleContext{ID: "a2a-task-idor-001"}).
		Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5, BindingState: state})
	outcomes := state.Snapshot()
	if len(outcomes) != 1 || outcomes[0].Binding != "HTTP+JSON" ||
		outcomes[0].Status != attack.BindingNotAttempted || outcomes[0].Reason != "owner credential required" {
		t.Fatalf("binding outcomes=%+v", outcomes)
	}
}

func TestTaskIDOR_ReportsAdvertisedInterfaceLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" {
			http.NotFound(w, r)
			return
		}
		interfaces := make([]map[string]string, 17)
		for i := range interfaces {
			interfaces[i] = map[string]string{
				"protocolBinding": "HTTP+JSON", "url": "http://" + r.Host + "/rest/" + strconv.Itoa(i),
				"protocolVersion": "untrusted version",
			}
		}
		writeJSON(w, map[string]interface{}{"supportedInterfaces": interfaces})
	}))
	defer srv.Close()
	state := &attack.BindingState{}
	_, _ = a2a.NewTaskIDORExecutor(attack.RuleContext{ID: "a2a-task-idor-001"}).
		Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5, BindingState: state})
	outcomes := state.Snapshot()
	if len(outcomes) != 17 || outcomes[16].Binding != "HTTP+JSON (additional interfaces)" ||
		outcomes[16].Status != attack.BindingNotAttempted {
		t.Fatalf("binding outcomes=%+v", outcomes)
	}
	for _, outcome := range outcomes {
		if strings.Contains(outcome.Binding, "untrusted") {
			t.Fatalf("untrusted card version in binding label: %+v", outcome)
		}
	}
}
