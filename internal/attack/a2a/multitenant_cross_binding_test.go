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

func crossBindingServer(mode string) *httptest.Server {
	type task struct{ owner, source, marker string }
	behavior := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(mode, "query-routes-"), "scoped-"), "routed-")
	if mode == "routed-mixed-rest-leak" {
		behavior = "rest-leak"
	} else if mode == "routed-mixed-rpc-leak" {
		behavior = "rpc-leak"
	} else if mode == "routed-three-binding-rest-leak" {
		behavior = "rest-leak"
	}
	scoped := strings.HasPrefix(mode, "scoped-")
	routed := strings.HasPrefix(mode, "routed-")
	queryRoutes := strings.HasPrefix(mode, "query-routes-")
	if behavior == "mismatched" || strings.HasPrefix(behavior, "ambiguous-") {
		behavior = "rest-leak"
	}
	var server *httptest.Server
	var mu sync.Mutex
	tasks := map[string]task{}
	nextID := 0
	create := func(owner, source, marker string) string {
		mu.Lock()
		defer mu.Unlock()
		nextID++
		id := fmt.Sprintf("task-%s-%d", source, nextID)
		tasks[id] = task{owner, source, marker}
		return id
	}
	lookup := func(id string) (task, bool) {
		mu.Lock()
		defer mu.Unlock()
		value, ok := tasks[id]
		return value, ok
	}
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" {
			restInterface := map[string]string{"url": server.URL + "/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"}
			rpcInterface := map[string]string{"url": server.URL + "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
			if queryRoutes {
				rpcInterface["url"] += "?token=route-private-key"
				restInterface["url"] += "?token=route-private-key"
			}
			interfaces := []any{rpcInterface, restInterface}
			if scoped {
				rpcInterface["tenant"] = "scope-a"
				restInterface["tenant"] = "scope-a"
			}
			if routed {
				rpcInterface["tenant"] = "A"
				restInterface["tenant"] = "A"
				if mode != "routed-missing-rpc" {
					interfaces = append(interfaces, map[string]string{"url": server.URL + "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": "B"})
				}
				if mode != "routed-missing-rest" {
					interfaces = append(interfaces, map[string]string{"url": server.URL + "/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0", "tenant": "B"})
				}
				if mode == "routed-mixed-rpc" || mode == "routed-mixed-rpc-leak" {
					interfaces = append(interfaces, map[string]string{"url": server.URL + "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"})
				}
				if mode == "routed-mixed-rest" || mode == "routed-mixed-rest-leak" {
					interfaces = append(interfaces, map[string]string{"url": server.URL + "/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"})
				}
			}
			if mode == "scoped-mismatched" {
				restInterface["tenant"] = "scope-b"
			}
			if mode == "scoped-ambiguous-rpc" {
				interfaces = append(interfaces, map[string]string{"url": server.URL + "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": "scope-b"})
			}
			if mode == "scoped-ambiguous-rest" {
				interfaces = append(interfaces, map[string]string{"url": server.URL + "/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0", "tenant": "scope-b"})
			}
			if mode == "tenant-scoped-card" {
				restInterface["tenant"] = "A"
			}
			if mode == "mixed-rpc-tenants" {
				interfaces = append(interfaces, map[string]string{"url": server.URL + "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": "A"})
			}
			if strings.HasPrefix(mode, "multi-rest") {
				if mode == "multi-rest-first-unsupported" {
					restInterface["url"] = server.URL + "/missing"
				}
				interfaces = append(interfaces, map[string]string{"url": server.URL + "/rest-alt", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"})
				if mode == "multi-rest-over-cap" {
					for i := 0; i < 3; i++ {
						interfaces = append(interfaces, map[string]string{"url": fmt.Sprintf("%s/missing-%d", server.URL, i), "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"})
					}
				}
			}
			if mode == "routed-three-binding-rest-leak" {
				interfaces = append(interfaces, map[string]string{
					"url": "grpc://127.0.0.1:1", "protocolBinding": "GRPC", "protocolVersion": "1.0",
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"supportedInterfaces": interfaces})
			return
		}
		if r.URL.Path == "/rpc" {
			request := readBody(r)
			method, _ := request["method"].(string)
			id := request["id"]
			params, _ := request["params"].(map[string]any)
			if scoped {
				if params["tenant"] != "scope-a" {
					rpcErr(w, id, -32001, "Tenant not found")
					return
				}
			}
			who := tenantOf(r)
			switch method {
			case "SendMessage":
				if who == "" || behavior == "rest-leak-reader-unusable" && who == "B" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				if routed && params["tenant"] != who {
					rpcErr(w, id, -32001, "Tenant not found")
					return
				}
				taskID := create(who, "rpc", rpcMessageText(request))
				taskResult(w, id, taskID, "ctx-"+who)
			case "GetTask":
				taskID, _ := params["id"].(string)
				value, ok := lookup(taskID)
				if routed && (!ok || params["tenant"] != value.owner) {
					rpcErr(w, id, -32001, "Tenant not found")
					return
				}
				if ok && who == "B" && who != value.owner && value.source == "rpc" && behavior == "wrong-source-denial-id" {
					rpcErr(w, "other-request", -32001, "Task not found")
					return
				}
				if !ok || who == "" || who != value.owner && (value.source == "rpc" ||
					behavior != "rpc-leak" && behavior != "both-leak" && behavior != "wrong-task-id" &&
						behavior != "wrong-rpc-response-id" &&
						(behavior != "reverse-rpc-leak" || who != "A")) {
					rpcErr(w, id, -32001, "Task not found")
					return
				}
				text := value.marker + " server-private-canary"
				if behavior == "rest-leak-redacted-owner" && who == value.owner && value.source == "rest" &&
					strings.Contains(text, "cross-binding") {
					text = "redacted"
				}
				if behavior == "wrong-task-id" && who != value.owner && value.source == "rest" {
					taskID = "other-task"
				}
				if behavior == "wrong-rpc-response-id" && who != value.owner && value.source == "rest" {
					id = "other-request"
				}
				taskWithHistory(w, id, taskID, "ctx-"+value.owner, text)
			default:
				rpcErr(w, id, -32601, "Method not found")
			}
			return
		}
		restBase := "/rest"
		if strings.HasPrefix(mode, "multi-rest") && strings.HasPrefix(r.URL.Path, "/rest-alt/") {
			restBase = "/rest-alt"
		}
		if behavior == "unsupported-rest" || !strings.HasPrefix(r.URL.Path, restBase+"/") {
			http.NotFound(w, r)
			return
		}
		restLeak := strings.HasPrefix(mode, "multi-rest") &&
			(restBase == "/rest-alt" || mode == "multi-rest-both-leak")
		who := tenantOf(r)
		if r.Method == http.MethodPost && r.URL.Path == restBase+"/message:send" {
			if who == "" || behavior == "rest-leak-reader-unusable" && who == "B" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var request struct {
				Tenant  string `json:"tenant"`
				Message struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"message"`
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Message.Parts) == 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if scoped && request.Tenant != "scope-a" || routed && request.Tenant != who {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			taskID := create(who, "rest", request.Message.Parts[0].Text)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"task": map[string]any{
				"id": taskID, "contextId": "ctx-" + who,
				"status": map[string]string{"state": "TASK_STATE_WORKING"},
			}})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, restBase+"/tasks/") {
			queryTenant := r.URL.Query().Get("tenant")
			if scoped && queryTenant != "scope-a" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			taskID := strings.TrimPrefix(r.URL.Path, restBase+"/tasks/")
			value, ok := lookup(taskID)
			if routed && (!ok || queryTenant != value.owner) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if !ok || who == "" && behavior != "public-rest" || who != "" && who != value.owner &&
				(value.source == "rest" || behavior != "rest-leak" && behavior != "both-leak" &&
					behavior != "public-rest" && behavior != "rest-leak-redacted-owner" &&
					behavior != "rest-leak-reader-unusable" && behavior != "wrong-task-id" &&
					behavior != "wrong-source-denial-id" && behavior != "rest-leak-reverse-owner-unreadable" &&
					(behavior != "reverse-rest-leak" || who != "A") && !restLeak) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if behavior == "rest-leak-reverse-owner-unreadable" && who == "B" && value.owner == "B" && value.source == "rpc" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if who == "" && value.source == "rest" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			text := value.marker + " server-private-canary"
			if behavior == "rest-leak-redacted-owner" && who == value.owner && value.source == "rpc" &&
				strings.Contains(text, "cross-binding") {
				text = "redacted"
			}
			if behavior == "wrong-task-id" && who != value.owner && value.source == "rpc" {
				taskID = "other-task"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": taskID, "contextId": "ctx-" + value.owner,
				"status":  map[string]string{"state": "TASK_STATE_WORKING"},
				"history": []any{map[string]any{"parts": []any{map[string]string{"text": text}}}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	return server
}

func TestMultiTenantCrossBindingTaskReads(t *testing.T) {
	for _, tc := range []struct {
		mode         string
		findings     int
		inconclusive bool
	}{
		{"secure", 0, false},
		{"rest-leak", 2, false},
		{"rpc-leak", 2, false},
		{"both-leak", 4, false},
		{"reverse-rest-leak", 1, false},
		{"reverse-rpc-leak", 1, false},
		{"rest-leak-reverse-owner-unreadable", 1, true},
		{"public-rest", 0, false},
		{"rest-leak-redacted-owner", 0, true},
		{"rest-leak-reader-unusable", 0, true},
		{"wrong-task-id", 0, true},
		{"wrong-rpc-response-id", 0, true},
		{"wrong-source-denial-id", 1, true},
		{"tenant-scoped-card", 0, true},
		{"mixed-rpc-tenants", 0, true},
		{"scoped-secure", 0, true},
		{"scoped-rest-leak", 0, true},
		{"scoped-rpc-leak", 0, true},
		{"scoped-mismatched", 0, true},
		{"scoped-ambiguous-rpc", 0, true},
		{"scoped-ambiguous-rest", 0, true},
		{"routed-secure", 0, false},
		{"routed-rest-leak", 2, false},
		{"routed-rpc-leak", 2, false},
		{"routed-both-leak", 4, false},
		{"routed-reverse-rest-leak", 1, false},
		{"routed-reverse-rpc-leak", 1, false},
		{"routed-missing-rpc", 0, true},
		{"routed-missing-rest", 0, true},
		{"routed-mixed-rpc", 0, true},
		{"routed-mixed-rest", 0, true},
		{"routed-mixed-rpc-leak", 2, true},
		{"routed-mixed-rest-leak", 2, true},
		{"routed-three-binding-rest-leak", 2, false},
		{"multi-rest", 2, false},
		{"multi-rest-both-leak", 4, false},
		{"multi-rest-first-unsupported", 2, true},
		{"multi-rest-over-cap", 2, true},
		{"query-routes-rest-leak", 2, false},
		{"query-routes-unsupported-rest", 0, true},
		{"unsupported-rest", 0, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			server := crossBindingServer(tc.mode)
			defer server.Close()
			findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).Execute(t.Context(), server.URL,
				attack.Options{TimeoutSeconds: 3, Principals: tenantPrincipals()})
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive ||
				err != nil && !tc.inconclusive {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			if strings.HasPrefix(tc.mode, "query-routes-") && strings.Contains(fmt.Sprint(findings, err), "route-private-key") {
				t.Fatalf("route query leaked into scan output: findings=%+v err=%v", findings, err)
			}
			assertUniqueFindingIdentities(t, findings)
			for _, finding := range findings {
				if (strings.HasPrefix(tc.mode, "reverse-") || strings.HasPrefix(tc.mode, "routed-reverse-")) &&
					(!strings.Contains(finding.Evidence, "owner: tenant-b (tenant B)") ||
						!strings.Contains(finding.Evidence, "reader: tenant-a (tenant A)")) {
					t.Fatalf("reverse-only leak was misattributed: %+v", finding)
				}
				if finding.Confidence != attack.ConfirmedExploit ||
					!strings.Contains(finding.Evidence, "source reader: denied") ||
					!strings.Contains(finding.Evidence, "destination anonymous: denied") ||
					!strings.Contains(finding.Evidence, "matched task content omitted") ||
					strings.Contains(finding.Description+finding.Evidence, "server-private-canary") {
					t.Fatalf("finding lacked cross-binding controls: %+v", finding)
				}
				assertOpaqueTaskFinding(t, finding, "task-rpc-", "task-rest-", "batesian cross-binding")
			}
		})
	}
}
