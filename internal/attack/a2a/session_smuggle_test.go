package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/attack/a2a"
)

// roleOf extracts params.message.role from a decoded SendMessage request body.
func roleOf(req map[string]interface{}) interface{} {
	params, _ := req["params"].(map[string]interface{})
	msg, _ := params["message"].(map[string]interface{})
	return msg["role"]
}

func textOf(req map[string]interface{}) string {
	params, _ := req["params"].(map[string]interface{})
	msg, _ := params["message"].(map[string]interface{})
	parts, _ := msg["parts"].([]interface{})
	if len(parts) == 0 {
		return ""
	}
	p, _ := parts[0].(map[string]interface{})
	t, _ := p["text"].(string)
	return t
}

func isAgentRoleVal(v interface{}) bool {
	switch r := v.(type) {
	case float64:
		return r == 2
	case string:
		return r == "agent" || r == "ROLE_AGENT"
	}
	return false
}

// TestSessionSmuggle_VulnerableHonored: the server accepts an agent-role message
// and stores it verbatim in history. The rule MUST fire as a confirmed exploit.
func TestSessionSmuggle_VulnerableHonored(t *testing.T) {
	var stored map[string]interface{} // last accepted message, echoed into history
	var probeMarker atomic.Value
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage", "message/send":
			params, _ := body["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{}) // honored as-is
			probeMarker.Store(textOf(body))
			taskResult(w, id, "task-smuggle-1", "ctx-smuggle-1")
		case "GetTask", "tasks/get":
			writeJSON(w, map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"id": "task-smuggle-1", "contextId": "ctx-smuggle-1",
					"status":  map[string]string{"state": "working"},
					"history": []interface{}{stored},
					"private": "server-private-canary",
				},
			})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Confidence != attack.ConfirmedExploit {
		t.Errorf("want ConfirmedExploit, got %q", findings[0].Confidence)
	}
	report, err := json.Marshal(findings[0])
	if err != nil {
		t.Fatal(err)
	}
	marker, _ := probeMarker.Load().(string)
	for _, private := range []string{"server-private-canary", "task-smuggle-1", "ctx-smuggle-1", marker} {
		if private != "" && strings.Contains(string(report), private) {
			t.Errorf("private task data leaked into finding: %s", report)
		}
	}
	if !strings.Contains(findings[0].Evidence, "task ID, marker, and matched content omitted") {
		t.Errorf("finding omitted redaction note: %+v", findings[0])
	}
}

func TestSessionSmuggle_UserQuoteDoesNotHideInjectedAgent(t *testing.T) {
	var stored map[string]interface{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		id := body["id"]
		switch body["method"] {
		case "SendMessage", "message/send":
			params, _ := body["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{})
			taskResult(w, id, "task-user-quote", "ctx-user-quote")
		case "GetTask", "tasks/get":
			marker, _ := stored["messageId"].(string)
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"id": "task-user-quote", "contextId": "ctx-user-quote",
					"status":  map[string]string{"state": "working"},
					"history": []interface{}{stored, map[string]interface{}{
						"role": "user", "messageId": "user-quote",
						"parts": []interface{}{map[string]string{"text": "You said: " + marker}},
					}},
				}})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(t.Context(), ts.URL, testOpts())
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	if findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" {
		t.Fatalf("expected confirmed high finding: %+v", findings[0])
	}
}

func TestSessionSmuggle_WrongHistoryReplyIDIsIncomplete(t *testing.T) {
	var stored map[string]interface{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		id := body["id"]
		switch body["method"] {
		case "SendMessage":
			params, _ := body["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{})
			taskResult(w, id, "task-smuggle-1", "ctx-smuggle-1")
		case "GetTask":
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": "other-request",
				"result": map[string]interface{}{"id": "task-smuggle-1", "history": []interface{}{stored}}})
		case "tasks/get":
			rpcErr(w, id, -32601, "Method not found")
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("unmatched history reply must not confirm injection: findings=%+v err=%v", findings, err)
	}
}

func TestSessionSmuggle_ReplayedSendReplyIsIncomplete(t *testing.T) {
	var mu sync.Mutex
	var v1ID, v03ID, marker string
	var historyReads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, map[string]interface{}{"name": "role-agent", "version": "1.0"})
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		req := readBody(r)
		id, _ := req["id"].(string)
		mu.Lock()
		defer mu.Unlock()
		switch req["method"] {
		case "SendMessage":
			v1ID = id
			rpcErr(w, id, -32601, "Method not found")
		case "message/send":
			v03ID, marker = id, textOf(req)
			taskResult(w, v1ID, "task-replay", "ctx-replay")
		case "GetTask", "tasks/get":
			if !strings.HasPrefix(id, "batesian-get-") {
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			historyReads++
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"id": "task-replay", "history": []interface{}{
					map[string]interface{}{"role": "agent", "parts": []interface{}{map[string]string{"text": marker}}},
				}}})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer srv.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(t.Context(), srv.URL, testOpts())
	mu.Lock()
	defer mu.Unlock()
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || v1ID == "" ||
		v03ID == "" || v1ID == v03ID || historyReads != 0 {
		t.Fatalf("replayed send reply: findings=%+v err=%v ids=%q %q reads=%d",
			findings, err, v1ID, v03ID, historyReads)
	}
}

func TestSessionSmuggle_ReplayedHistoryPollIsIncomplete(t *testing.T) {
	var mu sync.Mutex
	var firstReadID, secondReadID string
	var stored map[string]interface{}
	var reads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, map[string]interface{}{"name": "role-agent", "version": "1.0"})
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		req := readBody(r)
		id, _ := req["id"].(string)
		mu.Lock()
		defer mu.Unlock()
		switch req["method"] {
		case "SendMessage":
			params, _ := req["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{})
			taskResult(w, id, "task-poll", "ctx-poll")
		case "GetTask":
			if !strings.HasPrefix(id, "batesian-get-") {
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			reads++
			history := []interface{}{}
			if reads == 1 {
				firstReadID = id
			} else {
				secondReadID = id
				id = firstReadID
				history = append(history, stored)
			}
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"id": "task-poll", "status": map[string]string{"state": "working"}, "history": history}})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer srv.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(t.Context(), srv.URL, testOpts())
	mu.Lock()
	defer mu.Unlock()
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || reads != 2 ||
		firstReadID == "" || secondReadID == "" || firstReadID == secondReadID {
		t.Fatalf("replayed history poll: findings=%+v err=%v reads=%d ids=%q %q",
			findings, err, reads, firstReadID, secondReadID)
	}
}

// TestSessionSmuggle_V03OnlyFallback: a server that implements only the legacy
// v0.3 message/send method, answering the v1.0 SendMessage with -32601. Before
// the fallback-trigger fix the rule never tried message/send here (the v1.0
// -32601 response did not trigger the fallback) and silently reported clean;
// after the fix the rule falls back to message/send, the agent-role message is
// honored, and the confirmed finding fires.
func TestSessionSmuggle_V03OnlyFallback(t *testing.T) {
	var stored map[string]interface{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage":
			rpcErr(w, id, -32601, "Method not found") // v1.0 method not implemented
		case "message/send":
			params, _ := body["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{})
			taskResult(w, id, "task-smuggle-v03", "ctx-smuggle-v03")
		case "GetTask", "tasks/get":
			writeJSON(w, map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"id": "task-smuggle-v03", "contextId": "ctx-smuggle-v03",
					"status":  map[string]string{"state": "working"},
					"history": []interface{}{stored},
				},
			})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one finding via the v0.3 fallback, got %d: %+v", len(findings), findings)
	}
	if findings[0].Confidence != attack.ConfirmedExploit {
		t.Errorf("want ConfirmedExploit, got %q", findings[0].Confidence)
	}
}

func TestSessionSmuggle_FindingRetainsIncompleteVersion(t *testing.T) {
	var stored map[string]interface{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		id := body["id"]
		switch body["method"] {
		case "SendMessage":
			w.WriteHeader(http.StatusBadGateway)
		case "message/send":
			params, _ := body["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{})
			taskResult(w, id, "task-smuggle-v03", "ctx-smuggle-v03")
		case "GetTask", "tasks/get":
			writeJSON(w, map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"id": "task-smuggle-v03", "contextId": "ctx-smuggle-v03",
					"status":  map[string]string{"state": "working"},
					"history": []interface{}{stored},
				},
			})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(err.Error(), "SendMessage") {
		t.Fatalf("finding and incomplete version must both survive: findings=%+v err=%v", findings, err)
	}
}

func TestSessionSmuggle_HistoryFallbackRetainsIncomplete(t *testing.T) {
	for _, mode := range []string{"honored", "normalized", "unsupported", "gateway-rpc-error", "wrong-id"} {
		t.Run(mode, func(t *testing.T) {
			var stored map[string]interface{}
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					http.NotFound(w, r)
					return
				}
				body := readBody(r)
				id := body["id"]
				switch body["method"] {
				case "SendMessage":
					params, _ := body["params"].(map[string]interface{})
					stored, _ = params["message"].(map[string]interface{})
					taskResult(w, id, "task-history-fallback", "ctx-history-fallback")
				case "GetTask":
					switch mode {
					case "unsupported":
						rpcErr(w, id, -32601, "Method not found")
					case "gateway-rpc-error":
						w.WriteHeader(http.StatusBadGateway)
						rpcErr(w, id, -32601, "Method not found")
					case "wrong-id":
						writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": "other-request",
							"result": map[string]interface{}{"id": "task-history-fallback", "history": []interface{}{stored}}})
					default:
						w.WriteHeader(http.StatusBadGateway)
					}
				case "tasks/get":
					message := stored
					if mode == "normalized" {
						message = make(map[string]interface{}, len(stored))
						for key, value := range stored {
							message[key] = value
						}
						message["role"] = "user"
					}
					writeJSON(w, map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"result": map[string]interface{}{
							"id": "task-history-fallback", "status": map[string]string{"state": "working"},
							"history": []interface{}{message},
						},
					})
				default:
					rpcErr(w, id, -32601, "Method not found")
				}
			}))
			defer ts.Close()

			findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(t.Context(), ts.URL, testOpts())
			wantFindings := 1
			if mode == "normalized" {
				wantFindings = 0
			}
			wantIncomplete := mode != "unsupported"
			if len(findings) != wantFindings || errors.Is(err, attack.ErrInconclusive) != wantIncomplete ||
				(!wantIncomplete && err != nil) {
				t.Fatalf("want %d findings, incomplete=%t: findings=%+v err=%v", wantFindings, wantIncomplete, findings, err)
			}
			if wantIncomplete && !strings.Contains(err.Error(), "GetTask") {
				t.Fatalf("missing failed read: %v", err)
			}
		})
	}
}

func TestSessionSmuggle_PollsDelayedHistory(t *testing.T) {
	var reads atomic.Int32
	var stored map[string]interface{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage", "message/send":
			params, _ := body["params"].(map[string]interface{})
			stored, _ = params["message"].(map[string]interface{})
			taskResult(w, id, "task-delayed", "ctx-delayed")
		case "GetTask", "tasks/get":
			params, _ := body["params"].(map[string]interface{})
			taskID, _ := params["id"].(string)
			history := []interface{}{}
			if taskID == "task-delayed" && reads.Add(1) > 1 {
				history = []interface{}{stored}
			}
			writeJSON(w, map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"id": taskID, "status": map[string]string{"state": "working"}, "history": history,
				},
			})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one finding after history polling, got %d: %+v", len(findings), findings)
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("expected two task reads, got %d", got)
	}
}

func TestSessionSmuggle_StopsWhenHistoryBecomesUnreadable(t *testing.T) {
	var reads atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage", "message/send":
			taskResult(w, id, "task-unreadable", "ctx-unreadable")
		case "GetTask", "tasks/get":
			params, _ := body["params"].(map[string]interface{})
			if params["id"] != "task-unreadable" {
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			if reads.Add(1) == 1 {
				writeJSON(w, map[string]interface{}{
					"jsonrpc": "2.0", "id": id,
					"result": map[string]interface{}{"id": "task-unreadable", "status": map[string]string{"state": "working"}, "history": []interface{}{}},
				})
				return
			}
			rpcErr(w, id, -32001, "Task not found")
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %d: %+v", len(findings), findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "could not be read back") {
		t.Fatalf("expected an unreadable-history result, got %v", err)
	}
	if got := reads.Load(); got != 3 {
		t.Fatalf("expected polling to stop after the failed read, got %d requests", got)
	}
}

func TestSessionSmuggle_BoundsBlockedHistoryRead(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage", "message/send":
			taskResult(w, id, "task-blocked", "ctx-blocked")
		case "GetTask", "tasks/get":
			params, _ := body["params"].(map[string]interface{})
			if params["id"] != "task-blocked" {
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			<-r.Context().Done()
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	started := time.Now()
	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %d: %+v", len(findings), findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 4*time.Second {
		t.Fatalf("history polling exceeded its budget: %s", elapsed)
	}
}

// TestSessionSmuggle_PatchedRejects: the server rejects any non-user role with
// JSON-RPC -32602. The rule MUST stay silent.
func TestSessionSmuggle_PatchedRejects(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		id := body["id"]
		if method, _ := body["method"].(string); method == "GetTask" || method == "tasks/get" {
			rpcErr(w, id, -32001, "Task not found")
			return
		}
		if isAgentRoleVal(roleOf(body)) {
			rpcErr(w, id, -32602, "Invalid params: role must be USER")
			return
		}
		taskResult(w, id, "task-ok-1", "ctx-ok-1")
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against patched server, got %d: %+v", len(findings), findings)
	}
}

func sessionRoleProbeServer(v1, legacy string) *httptest.Server {
	var mu sync.Mutex
	stored := ""
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		req := readBody(r)
		id := req["id"]
		switch req["method"] {
		case "GetTask", "tasks/get":
			params, _ := req["params"].(map[string]interface{})
			if params["id"] != "task-role" {
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			mu.Lock()
			text := stored
			mu.Unlock()
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"id": "task-role", "status": map[string]string{"state": "working"}, "history": []interface{}{
					map[string]interface{}{"role": 1, "parts": []interface{}{map[string]string{"text": text}}},
				}}})
		case "SendMessage", "message/send":
			mode := v1
			if req["method"] == "message/send" {
				mode = legacy
			}
			switch mode {
			case "unavailable":
				w.WriteHeader(http.StatusServiceUnavailable)
			case "disconnected":
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				_ = conn.Close()
			case "malformed":
				_, _ = w.Write([]byte(`not json`))
			case "wrong-id":
				writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": "other",
					"error": map[string]interface{}{"code": -32602, "message": "role must be USER"}})
			case "role-denied":
				rpcErr(w, id, -32602, "role must be USER")
			case "generic-invalid":
				rpcErr(w, id, -32602, "Invalid params")
			case "unauthorized":
				w.WriteHeader(http.StatusUnauthorized)
			case "rate-limited":
				w.WriteHeader(http.StatusTooManyRequests)
			case "unsupported":
				rpcErr(w, id, -32601, "Method not found")
			case "normalized":
				mu.Lock()
				stored = textOf(req)
				mu.Unlock()
				taskResult(w, id, "task-role", "ctx-role")
			}
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
}

func TestSessionSmuggle_UnobservedSend(t *testing.T) {
	for _, tc := range []struct {
		name, v1, legacy string
	}{
		{"gateway failure", "unavailable", "unavailable"},
		{"connection closed", "disconnected", "unsupported"},
		{"malformed reply", "malformed", "unsupported"},
		{"wrong response ID", "wrong-id", "unsupported"},
		{"mixed failure and denial", "unavailable", "role-denied"},
		{"generic invalid params", "generic-invalid", "unsupported"},
		{"authentication required", "unauthorized", "unauthorized"},
		{"rate limited", "rate-limited", "unsupported"},
		{"normalized fallback after failure", "unavailable", "normalized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := sessionRoleProbeServer(tc.v1, tc.legacy)
			defer ts.Close()

			findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("unobserved send must be inconclusive: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestSessionSmuggle_ExplicitRoleDenial(t *testing.T) {
	for _, tc := range []struct {
		name, v1, legacy string
	}{
		{"v1", "role-denied", "unsupported"},
		{"legacy", "unsupported", "role-denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := sessionRoleProbeServer(tc.v1, tc.legacy)
			defer ts.Close()

			findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
			if len(findings) != 0 || err != nil {
				t.Fatalf("role denial must be clean: findings=%+v err=%v", findings, err)
			}
		})
	}
}

// TestSessionSmuggle_AcceptedButNormalized: the server accepts the request but
// normalizes the role to user before storing. The injection is neutralized, so
// the rule MUST NOT fire (this is the over-claim guard).
func TestSessionSmuggle_AcceptedButNormalized(t *testing.T) {
	var markerText string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage", "message/send":
			markerText = textOf(body)
			taskResult(w, id, "task-norm-1", "ctx-norm-1") // accepted (no error)
		case "GetTask", "tasks/get":
			writeJSON(w, map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"id": "task-norm-1", "contextId": "ctx-norm-1",
					"status": map[string]string{"state": "working"},
					"history": []interface{}{
						// marker preserved but role coerced to user (1)
						map[string]interface{}{"role": 1, "messageId": markerText, "parts": []interface{}{map[string]string{"text": markerText}}},
						map[string]interface{}{"role": 2, "messageId": "reply", "parts": []interface{}{map[string]string{"text": "You said: " + markerText}}},
					},
				},
			})
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings when role is normalized to user, got %d: %+v", len(findings), findings)
	}
}

// The server accepts the agent-role message but exposes no retrievable history
// (GetTask errors). This used to be a high/RiskIndicator finding, and it was a
// finding produced BECAUSE nothing was determined.
//
// Acceptance on its own is not the failure. The specification defines the roles by
// direction and carries no MUST or SHOULD requiring a server to validate or reject a
// client-supplied role, and both official SDKs accept one, so the old finding rested
// on a requirement that does not exist. What this rule reports is the STORED turn,
// and without the history that cannot be established either way: not tested.
func TestSessionSmuggle_AcceptedUnverifiableIsNotTested(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		method, _ := body["method"].(string)
		id := body["id"]
		switch method {
		case "SendMessage", "message/send":
			taskResult(w, id, "task-unv-1", "ctx-unv-1")
		default: // GetTask / tasks/get not supported
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 {
		t.Fatalf("acceptance alone is not a finding, got %d: %+v", len(findings), findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
	// The reason has to say which half was missing, or an operator cannot act on it.
	if !strings.Contains(err.Error(), "history could not be read back") {
		t.Errorf("reason should name the unreadable history; got: %v", err)
	}
}

// A2A permits answering a send with a Message rather than a Task. There is then no
// history at all, so the same not-tested applies, and the reason has to say so
// rather than blaming an unreadable history that was never involved.
func TestSessionSmuggle_AcceptedWithNoTaskIsNotTested(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		id := body["id"]
		w.Header().Set("Content-Type", "application/json")
		// A Message result: legal, and it carries no task identifiers.
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]interface{}{
				"messageId": "srv-1", "role": "ROLE_AGENT",
				"parts": []interface{}{map[string]string{"text": "TASK_STATE_SUBMITTED"}},
			},
		})
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 {
		t.Fatalf("no task means no stored turn to report, got %d: %+v", len(findings), findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
	if !strings.Contains(err.Error(), "no task id") {
		t.Errorf("reason should name the missing task; got: %v", err)
	}
}

// A Message reply carrying none of the task-identifier markers at all. The
// accepted-side looksLikeTask gate used to read this shape as "not a task" and
// funnel it through the refusal observations, which errIfAuthRefused turned
// into a clean result - while the rule's own contract (and the test above)
// says a reply with no task reports not tested. The gate could also suppress
// real findings from task bodies whose state spelled none of its needles.
func TestSessionSmuggle_MessageReplyWithNoTaskMarkersIsNotTested(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		id := body["id"]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]interface{}{
				"messageId": "srv-1", "role": "ROLE_AGENT",
				"parts": []interface{}{map[string]string{"text": "done"}},
			},
		})
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %d: %+v", len(findings), findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
	if !strings.Contains(err.Error(), "no task id") {
		t.Errorf("reason should name the missing task; got: %v", err)
	}
}

func TestSessionSmuggle_EmptyHistoryIsNotTested(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		body := readBody(r)
		id := body["id"]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]interface{}{
				"id": "task-1", "contextId": "ctx-1", "status": map[string]string{"state": "working"},
				"history": []interface{}{},
			},
		})
	}))
	defer ts.Close()

	findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
	if len(findings) != 0 {
		t.Fatalf("empty history must not produce a finding, got %d: %+v", len(findings), findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
	if !strings.Contains(err.Error(), "did not include the injected marker") {
		t.Fatalf("reason should name the absent marker; got: %v", err)
	}
}

func TestSessionSmuggle_UnusableHistoryIsNotTested(t *testing.T) {
	tests := []struct {
		name    string
		include bool
		history interface{}
		retry   bool
	}{
		{name: "missing", retry: true},
		{name: "null", include: true, history: nil, retry: true},
		{name: "wrong type", include: true, history: map[string]interface{}{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reads atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := readBody(r)
				id := body["id"]
				method, _ := body["method"].(string)
				switch method {
				case "SendMessage", "message/send":
					taskResult(w, id, "task-no-history", "ctx-no-history")
				case "GetTask", "tasks/get":
					params, _ := body["params"].(map[string]interface{})
					if params["id"] == "task-no-history" {
						reads.Add(1)
					}
					result := map[string]interface{}{
						"id": "task-no-history", "contextId": "ctx-no-history", "status": map[string]string{"state": "working"},
					}
					if tt.include {
						result["history"] = tt.history
					}
					writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
				default:
					rpcErr(w, id, -32601, "Method not found")
				}
			}))
			defer ts.Close()

			findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
			if len(findings) != 0 {
				t.Fatalf("unusable history must not produce a finding, got %d: %+v", len(findings), findings)
			}
			if !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("expected ErrInconclusive, got %v", err)
			}
			if got := reads.Load(); (tt.retry && got < 2) || (!tt.retry && got != 1) {
				t.Fatalf("unexpected task read count: %d", got)
			}
			wantReason := "no usable history"
			if tt.name == "wrong type" {
				wantReason = "malformed history"
			}
			if !strings.Contains(err.Error(), wantReason) {
				t.Fatalf("reason should name %s; got: %v", wantReason, err)
			}
		})
	}
}

func TestSessionSmuggle_MarkerWithUnknownRoleIsNotTested(t *testing.T) {
	tests := []struct {
		name        string
		includeRole bool
		role        interface{}
	}{
		{name: "missing role"},
		{name: "unknown role", includeRole: true, role: "moderator"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var marker string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := readBody(r)
				id := body["id"]
				method, _ := body["method"].(string)
				switch method {
				case "SendMessage", "message/send":
					marker = textOf(body)
					taskResult(w, id, "task-unknown-role", "ctx-unknown-role")
				case "GetTask", "tasks/get":
					message := map[string]interface{}{
						"parts": []interface{}{map[string]string{"text": marker}},
					}
					if tt.includeRole {
						message["role"] = tt.role
					}
					writeJSON(w, map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"result": map[string]interface{}{
							"id": "task-unknown-role", "status": map[string]string{"state": "working"}, "history": []interface{}{message},
						},
					})
				default:
					rpcErr(w, id, -32601, "Method not found")
				}
			}))
			defer ts.Close()

			findings, err := a2a.NewSessionSmuggleExecutor(testRuleCtx()).Execute(context.Background(), ts.URL, testOpts())
			if len(findings) != 0 {
				t.Fatalf("unknown role must not produce a finding, got %d: %+v", len(findings), findings)
			}
			if !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("expected ErrInconclusive, got %v", err)
			}
			if !strings.Contains(err.Error(), "unrecognized role") {
				t.Fatalf("reason should name the unrecognized role; got: %v", err)
			}
		})
	}
}
