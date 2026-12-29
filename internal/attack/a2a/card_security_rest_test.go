package a2a_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func cardSecurityRESTServer(mode string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "message-v03" && r.URL.Path == "/.well-known/agent.json" {
			writeJSON(w, map[string]interface{}{
				"name": "Legacy REST security fixture", "url": "http://" + r.Host + "/rest",
				"preferredTransport": "HTTP+JSON",
				"securitySchemes": map[string]interface{}{"bearerAuth": map[string]interface{}{
					"httpAuthSecurityScheme": map[string]string{"scheme": "Bearer"}}},
				"security": []interface{}{map[string]interface{}{"bearerAuth": []string{}}},
				"additionalInterfaces": []interface{}{map[string]string{
					"url": "http://" + r.Host + "/rest", "transport": "HTTP+JSON", "protocolVersion": "0.3.0"}},
			})
			return
		}
		if r.URL.Path == "/.well-known/agent-card.json" {
			if mode == "message-v03" {
				http.NotFound(w, r)
				return
			}
			interfaces := []interface{}{map[string]string{
				"url": "http://" + r.Host + "/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"}}
			if mode == "two-rest-vulnerable" {
				interfaces = append(interfaces, map[string]string{
					"url": "http://" + r.Host + "/rest-alt", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"})
			}
			if mode == "rpc-down" || mode == "mixed-vulnerable" || mode == "mixed-rest-down" {
				interfaces = append(interfaces, map[string]string{
					"url": "http://" + r.Host + "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"})
			}
			writeJSON(w, map[string]interface{}{
				"name": "REST security fixture", "description": "test", "version": "1.0.0",
				"capabilities": map[string]interface{}{}, "skills": []interface{}{},
				"defaultInputModes": []string{"text/plain"}, "defaultOutputModes": []string{"text/plain"},
				"securitySchemes": map[string]interface{}{"bearerAuth": map[string]interface{}{
					"httpAuthSecurityScheme": map[string]string{"scheme": "Bearer"}}},
				"securityRequirements": []interface{}{map[string]interface{}{
					"schemes": map[string]interface{}{"bearerAuth": map[string]interface{}{"list": []string{"a2a:invoke"}}}}},
				"supportedInterfaces": interfaces,
			})
			return
		}
		if (mode == "mixed-vulnerable" || mode == "mixed-rest-down") &&
			r.URL.Path == "/rpc" && r.Method == http.MethodPost {
			var request struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					ID string `json:"id"`
				} `json:"params"`
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch request.Method {
			case "SendMessage", "message/send":
				writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": request.ID,
					"result": map[string]interface{}{"id": "rpc-task-1", "contextId": "rpc-context-1",
						"status": map[string]string{"state": "TASK_STATE_SUBMITTED"}}})
			case "GetTask", "tasks/get":
				if request.Params.ID == "rpc-task-1" {
					writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": request.ID,
						"result": map[string]interface{}{"id": "rpc-task-1", "contextId": "rpc-context-1",
							"status": map[string]string{"state": "TASK_STATE_SUBMITTED"}}})
					return
				}
				writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": request.ID,
					"error": map[string]interface{}{"code": -32001, "message": "Task not found"}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		path := r.URL.Path
		if mode == "two-rest-vulnerable" && strings.HasPrefix(path, "/rest-alt/") {
			path = "/rest/" + strings.TrimPrefix(path, "/rest-alt/")
		}
		if !strings.HasPrefix(path, "/rest/") {
			http.NotFound(w, r)
			return
		}
		if mode == "secure" || mode == "rpc-down" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if mode == "mixed-rest-down" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.Method == http.MethodPost && path == "/rest/message:send":
			if mode == "message-v03" {
				http.NotFound(w, r)
				return
			}
			if mode == "malformed" {
				writeJSON(w, map[string]bool{"ok": true})
				return
			}
			var request map[string]interface{}
			if json.NewDecoder(r.Body).Decode(&request) != nil || request["message"] == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if mode == "message-echo" {
				message, _ := request["message"].(map[string]interface{})
				message["role"] = "ROLE_AGENT"
				message["contextId"] = "rest-context-1"
				writeJSON(w, map[string]interface{}{"message": message})
				return
			}
			if mode == "message" || mode == "message-malformed" {
				parts := []interface{}{map[string]string{"text": "pong"}}
				if mode == "message-malformed" {
					parts = nil
				}
				writeJSON(w, map[string]interface{}{"message": map[string]interface{}{
					"messageId": "rest-reply-1", "contextId": "rest-context-1",
					"role": "ROLE_AGENT", "parts": parts,
				}})
				return
			}
			writeJSON(w, map[string]interface{}{"task": map[string]interface{}{
				"id": "rest-task-1", "contextId": "rest-context-1",
				"status": map[string]string{"state": "TASK_STATE_SUBMITTED"}}})
		case r.Method == http.MethodPost && path == "/rest/v1/message:send" && mode == "message-v03":
			writeJSON(w, map[string]interface{}{"message": map[string]interface{}{
				"messageId": "rest-v03-reply", "role": "ROLE_AGENT",
				"content": []interface{}{map[string]string{"text": "pong"}},
			}})
		case r.Method == http.MethodGet && path == "/rest/tasks/rest-task-1":
			if mode == "readback-malformed" {
				writeJSON(w, map[string]bool{"ok": true})
				return
			}
			writeJSON(w, map[string]interface{}{
				"id": "rest-task-1", "contextId": "rest-context-1",
				"status": map[string]string{"state": "TASK_STATE_SUBMITTED"}})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestCardSecurityRESTOnly(t *testing.T) {
	for _, tc := range []struct {
		mode        string
		wantFinding bool
		wantErr     bool
	}{
		{"vulnerable", true, false},
		{"secure", false, false},
		{"rpc-down", false, true},
		{"malformed", false, true},
		{"readback-malformed", true, true},
		{"message", true, false},
		{"message-v03", true, false},
		{"message-echo", false, true},
		{"message-malformed", false, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			srv := cardSecurityRESTServer(tc.mode)
			defer srv.Close()
			findings, err := runCardSec(t, srv)
			if (len(findings) == 1) != tc.wantFinding {
				t.Fatalf("findings = %+v, want finding %t", findings, tc.wantFinding)
			}
			if tc.wantErr != errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("error = %v, want inconclusive %t", err, tc.wantErr)
			}
			if tc.wantFinding {
				route := "POST /message:send"
				if tc.mode == "message-v03" {
					route = "POST /v1/message:send"
				}
				if !strings.Contains(findings[0].Evidence, route) {
					t.Fatalf("REST binding missing from evidence: %s", findings[0].Evidence)
				}
			}
			if tc.mode == "message" && !strings.Contains(findings[0].Evidence, "agent Message; ID omitted") {
				t.Fatalf("REST Message missing from evidence: %s", findings[0].Evidence)
			}
			if tc.mode == "message-v03" && !strings.Contains(findings[0].Evidence, "agent Message; ID omitted") {
				t.Fatalf("legacy REST Message missing from evidence: %s", findings[0].Evidence)
			}
			if tc.wantFinding {
				report, marshalErr := json.Marshal(findings)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				for _, value := range []string{"bearerAuth", "rest-task-1", "rest-reply-1", "rest-v03-reply"} {
					if strings.Contains(string(report), value) {
						t.Errorf("finding contains a card scheme or returned handle %q: %s", value, report)
					}
				}
			}
			if tc.mode == "readback-malformed" && strings.Contains(err.Error(), "rest-task-1") {
				t.Errorf("inconclusive reason contains the task handle: %v", err)
			}
		})
	}
}

func TestCardSecurityChecksRESTAfterRPCFinding(t *testing.T) {
	srv := cardSecurityRESTServer("mixed-vulnerable")
	defer srv.Close()
	findings, err := runCardSec(t, srv)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected findings for both advertised bindings, got %+v", findings)
	}
	if !strings.HasSuffix(findings[0].TargetURL, "/rpc") ||
		!strings.HasSuffix(findings[1].TargetURL, "/rest/message:send") {
		t.Fatalf("wrong binding coverage: %+v", findings)
	}
}

func TestCardSecurityChecksEveryRESTBinding(t *testing.T) {
	srv := cardSecurityRESTServer("two-rest-vulnerable")
	defer srv.Close()
	findings, err := runCardSec(t, srv)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected findings for both advertised REST bindings, got %+v", findings)
	}
	if !strings.HasSuffix(findings[0].TargetURL, "/rest/message:send") ||
		!strings.HasSuffix(findings[1].TargetURL, "/rest-alt/message:send") {
		t.Fatalf("wrong binding coverage: %+v", findings)
	}
}

func TestCardSecurityKeepsFindingWhenAnotherBindingFails(t *testing.T) {
	srv := cardSecurityRESTServer("mixed-rest-down")
	defer srv.Close()
	findings, err := runCardSec(t, srv)
	if len(findings) != 1 || !strings.HasSuffix(findings[0].TargetURL, "/rpc") {
		t.Fatalf("RPC finding was lost: %+v", findings)
	}
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("unavailable REST binding was not reported as incomplete: %v", err)
	}
}
