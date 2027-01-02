package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

// batchServer models an auth gate that may mishandle batch requests.
func batchServer(mode string) *httptest.Server {
	initResult := func(id interface{}) map[string]interface{} {
		caps := map[string]interface{}{"tools": map[string]interface{}{"listChanged": false}}
		if mode == "bypass-after-incomplete" {
			caps["resources"] = map[string]interface{}{}
		}
		return map[string]interface{}{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]interface{}{
				"protocolVersion": "2025-03-26",
				"serverInfo":      map[string]interface{}{"name": "batch-srv", "version": "1.0"},
				"capabilities":    caps,
			},
		}
	}
	toolsResult := func(id interface{}) map[string]interface{} {
		return map[string]interface{}{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "echo"}}},
		}
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "not-mcp" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		isBatch := len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '['
		authed := r.Header.Get("Authorization") != ""
		w.Header().Set("Content-Type", "application/json")

		var objs []map[string]interface{}
		if isBatch {
			_ = json.Unmarshal(raw, &objs)
		} else {
			var one map[string]interface{}
			_ = json.Unmarshal(raw, &one)
			objs = []map[string]interface{}{one}
		}

		enforce := !isBatch
		if mode == "secure" {
			enforce = true
		}
		if mode == "open" {
			enforce = false
		}

		respond := func(req map[string]interface{}) (map[string]interface{}, int) {
			method, _ := req["method"].(string)
			id := req["id"]
			switch method {
			case "initialize":
				if (mode == "bypass-init" || mode == "unrelated-init" || mode == "malformed-init" || mode == "secure") && enforce && !authed {
					return nil, http.StatusUnauthorized
				}
				if isBatch && mode == "unrelated-init" {
					return initResult(999), http.StatusOK
				}
				if isBatch && mode == "malformed-init" {
					return map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"result": map[string]interface{}{"protocolVersion": "2025-03-26"},
					}, http.StatusOK
				}
				return initResult(id), http.StatusOK
			case "notifications/initialized":
				return nil, http.StatusAccepted
			case "tools/list":
				if mode == "bypass-after-incomplete" {
					return nil, http.StatusServiceUnavailable
				}
				if (mode == "bypass-method" || mode == "unrelated-method" || mode == "null-method" || mode == "malformed-method" || mode == "secure") && enforce && !authed {
					return nil, http.StatusUnauthorized
				}
				if isBatch && mode == "unrelated-method" {
					return toolsResult(999), http.StatusOK
				}
				if isBatch && mode == "null-method" {
					return toolsResult(nil), http.StatusOK
				}
				if isBatch && mode == "malformed-method" {
					return map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": map[string]interface{}{}}, http.StatusOK
				}
				return toolsResult(id), http.StatusOK
			case "resources/list":
				if mode == "bypass-after-incomplete" && enforce && !authed {
					return nil, http.StatusUnauthorized
				}
				return map[string]interface{}{"jsonrpc": "2.0", "id": id,
					"result": map[string]interface{}{"resources": []interface{}{map[string]interface{}{"uri": "test://resource"}}}}, http.StatusOK
			default:
				return map[string]interface{}{"jsonrpc": "2.0", "id": id,
					"error": map[string]interface{}{"code": -32601, "message": "method not found"}}, http.StatusOK
			}
		}

		if isBatch {
			var arr []interface{}
			for _, req := range objs {
				resp, st := respond(req)
				if st == http.StatusUnauthorized {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if resp != nil {
					arr = append(arr, resp)
				}
			}
			_ = json.NewEncoder(w).Encode(arr)
			return
		}

		resp, st := respond(objs[0])
		if st != http.StatusOK {
			w.WriteHeader(st)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func runBatchBypass(t *testing.T, srv *httptest.Server) []attack.Finding {
	t.Helper()
	exec := mcpattack.NewBatchBypassExecutor(attack.RuleContext{
		ID:   "mcp-jsonrpc-batch-bypass-001",
		Name: "MCP JSON-RPC Batch Authentication Bypass",
	})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return findings
}

func TestBatchBypass_InitializeGate(t *testing.T) {
	srv := batchServer("bypass-init")
	defer srv.Close()

	findings := runBatchBypass(t, srv)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Confidence != attack.ConfirmedExploit {
		t.Errorf("expected ConfirmedExploit, got %v", f.Confidence)
	}
	if f.Severity != "high" {
		t.Errorf("expected high severity, got %q", f.Severity)
	}
}

func TestBatchBypass_MethodGate(t *testing.T) {
	srv := batchServer("bypass-method")
	defer srv.Close()

	if findings := runBatchBypass(t, srv); len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
}

func TestBatchBypass_ControlAuthCorrelation(t *testing.T) {
	base := batchServer("open")
	defer base.Close()

	for _, gate := range []struct{ method, id, result string }{
		{"initialize", "1", `{"protocolVersion":"2025-03-26","serverInfo":{"name":"fixture","version":"1"},"capabilities":{"tools":{}}}`},
		{"tools/list", "2", `{"tools":[]}`},
	} {
		for _, tc := range []struct {
			name         string
			status       int
			body         string
			inconclusive bool
		}{
			{"matching-id", http.StatusOK, `{"jsonrpc":"2.0","id":$id,"error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"decimal-id", http.StatusOK, `{"jsonrpc":"2.0","id":$id.0,"error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"exponent-id", http.StatusBadRequest, `{"jsonrpc":"2.0","id":$id.0E0,"error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"scaled-id", http.StatusOK, `{"jsonrpc":"2.0","id":$id0e-1,"error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"nearby-id", http.StatusOK, `{"jsonrpc":"2.0","id":$id.0000000000000000001,"error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"string-id", http.StatusOK, `{"jsonrpc":"2.0","id":"$id","error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"placeholder-id", http.StatusBadRequest, `{"jsonrpc":"2.0","id":"server-error","error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"null-id", http.StatusOK, `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"missing-id-200", http.StatusOK, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"missing-id-400", http.StatusBadRequest, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"null-result", http.StatusOK, `{"jsonrpc":"2.0","id":$id,"result":null,"error":{"code":-32000,"message":"Unauthorized"}}`, false},
			{"empty-object-result", http.StatusOK, `{"jsonrpc":"2.0","id":$id,"result":{},"error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"empty-string-result", http.StatusBadRequest, `{"jsonrpc":"2.0","id":$id,"result":"","error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"missing-code", http.StatusOK, `{"jsonrpc":"2.0","id":$id,"error":{"message":"Unauthorized"}}`, false},
			{"non-null-result-200", http.StatusOK, `{"jsonrpc":"2.0","id":$id,"result":$result,"error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"non-null-result-400", http.StatusBadRequest, `{"jsonrpc":"2.0","id":$id,"result":$result,"error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"unrelated-id-200", http.StatusOK, `{"jsonrpc":"2.0","id":999,"error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"unrelated-id-400", http.StatusBadRequest, `{"jsonrpc":"2.0","id":999,"error":{"code":-32000,"message":"Unauthorized"}}`, true},
			{"http-401-unrelated-body", http.StatusUnauthorized, `unrelated body`, false},
			{"http-401-empty-body", http.StatusUnauthorized, "", false},
		} {
			t.Run(gate.method+"/"+tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					var req struct {
						Method string `json:"method"`
					}
					if json.Unmarshal(raw, &req) == nil && req.Method == gate.method {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, strings.NewReplacer("$id", gate.id, "$result", gate.result).Replace(tc.body))
						return
					}
					// Keep valid batch results and the rest of the MCP handshake.
					r.Body = io.NopCloser(bytes.NewReader(raw))
					base.Config.Handler.ServeHTTP(w, r)
				}))
				defer srv.Close()

				exec := mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"})
				findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
				if tc.inconclusive {
					if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
						t.Fatalf("ambiguous control: findings=%+v, err=%v", findings, err)
					}
					if !strings.Contains(err.Error(), gate.method) {
						t.Fatalf("expected incomplete %s control, got %v", gate.method, err)
					}
					return
				}
				if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
					t.Fatalf("expected confirmed bypass: findings=%+v, err=%v", findings, err)
				}
			})
		}
	}
}

func TestBatchBypass_UnjudgedInitializeCandidate(t *testing.T) {
	for _, mode := range []string{"secure", "not-mcp", "bypass-init", "bypass-method"} {
		t.Run(mode, func(t *testing.T) {
			base := batchServer(mode)
			defer base.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var req struct {
					Method string `json:"method"`
				}
				if r.URL.Path == "/mcp" && json.Unmarshal(raw, &req) == nil && req.Method == "initialize" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":999,"error":{"code":-32000,"message":"Unauthorized"}}`)
					return
				}
				if mode == "secure" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				base.Config.Handler.ServeHTTP(w, r)
			}))
			defer srv.Close()

			exec := mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"})
			findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), srv.URL+"/mcp") {
				t.Fatalf("unjudged /mcp control must survive later candidates: findings=%+v, err=%v", findings, err)
			}
			if mode == "secure" || mode == "not-mcp" {
				if len(findings) != 0 {
					t.Fatalf("unfinished control must not produce a finding: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" || findings[0].TargetURL != srv.URL+"/" {
				t.Fatalf("expected confirmed bypass at the later candidate: findings=%+v, err=%v", findings, err)
			}
		})
	}
}

func TestBatchBypass_MissingIDRejectionIsClean(t *testing.T) {
	base := batchServer("open")
	defer base.Close()
	for _, method := range []string{"initialize", "tools/list"} {
		for _, tc := range []struct {
			name   string
			status int
			array  bool
		}{
			{"object-200", http.StatusOK, false},
			{"array-200", http.StatusOK, true},
			{"object-400", http.StatusBadRequest, false},
			{"array-400", http.StatusBadRequest, true},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					if strings.Contains(string(raw), `"`+method+`"`) {
						body := `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Unauthorized"}}`
						if tc.array && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
							body = "[" + body + "]"
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, body)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(raw))
					base.Config.Handler.ServeHTTP(w, r)
				}))
				defer srv.Close()
				if findings := runBatchBypass(t, srv); len(findings) != 0 {
					t.Fatalf("both requests rejected: %+v", findings)
				}
			})
		}
	}
}

func TestBatchBypass_RetainsFindingAfterIncompleteMethod(t *testing.T) {
	for _, tc := range []struct {
		name     string
		authBody string
	}{
		{"unavailable", ""},
		{"uncorrelated-auth", `{"jsonrpc":"2.0","id":999,"error":{"code":-32000,"message":"Unauthorized"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := batchServer("bypass-after-incomplete")
			defer base.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				if tc.authBody != "" && strings.Contains(string(raw), `"tools/list"`) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, tc.authBody)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				base.Config.Handler.ServeHTTP(w, r)
			}))
			defer srv.Close()

			findings, err := mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"}).
				Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "tools/list") {
				t.Fatalf("resource finding must survive incomplete tool control: findings=%+v err=%v", findings, err)
			}
			if findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" {
				t.Fatalf("expected confirmed resource bypass: %+v", findings)
			}
		})
	}
}

func TestBatchBypass_SecureNoFinding(t *testing.T) {
	srv := batchServer("secure")
	defer srv.Close()

	if findings := runBatchBypass(t, srv); len(findings) != 0 {
		t.Errorf("expected 0 findings when batches are gated too, got %d: %+v", len(findings), findings)
	}
}

func TestBatchBypass_FullyOpenNoFinding(t *testing.T) {
	srv := batchServer("open")
	defer srv.Close()

	if findings := runBatchBypass(t, srv); len(findings) != 0 {
		t.Errorf("expected 0 findings when there is no auth gate, got %d: %+v", len(findings), findings)
	}
}

func TestBatchBypass_NotMCP(t *testing.T) {
	srv := batchServer("not-mcp")
	defer srv.Close()

	assertInconclusive(t, mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"}), srv.URL, testOpts())
}

func TestBatchBypass_RequiresCorrelatedResult(t *testing.T) {
	for _, mode := range []string{"unrelated-init", "unrelated-method", "null-method"} {
		t.Run(mode, func(t *testing.T) {
			srv := batchServer(mode)
			defer srv.Close()

			exec := mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"})
			findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("unrelated response: findings=%+v, err=%v", findings, err)
			}
		})
	}
}

func TestBatchBypass_RequiresExpectedResultShape(t *testing.T) {
	for _, mode := range []string{"malformed-init", "malformed-method"} {
		t.Run(mode, func(t *testing.T) {
			srv := batchServer(mode)
			defer srv.Close()

			exec := mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"})
			findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("malformed response: findings=%+v, err=%v", findings, err)
			}
		})
	}
}

func TestBatchBypass_FailedChecksAreIncomplete(t *testing.T) {
	for _, mode := range []string{
		"initialize batch error", "initialize batch timeout", "method batch error",
		"method batch timeout", "method control timeout", "notification error", "notification rpc error",
	} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/mcp" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				body, _ := io.ReadAll(r.Body)
				isBatch := strings.HasPrefix(strings.TrimSpace(string(body)), "[")
				switch {
				case isBatch:
					if strings.Contains(mode, "batch timeout") {
						w.WriteHeader(http.StatusRequestTimeout)
					} else {
						w.WriteHeader(http.StatusBadGateway)
					}
				case strings.Contains(string(body), "notifications/initialized"):
					switch mode {
					case "notification error":
						w.WriteHeader(http.StatusBadGateway)
					case "notification rpc error":
						_ = json.NewEncoder(w).Encode(map[string]interface{}{
							"jsonrpc": "2.0", "error": map[string]interface{}{
								"code": -32603, "message": "initialization failed",
							},
						})
					default:
						w.WriteHeader(http.StatusAccepted)
					}
				case strings.Contains(string(body), "initialize") && strings.HasPrefix(mode, "initialize batch"):
					w.WriteHeader(http.StatusUnauthorized)
				case strings.Contains(string(body), "initialize"):
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": 1,
						"result": map[string]interface{}{
							"protocolVersion": "2025-03-26",
							"serverInfo":      map[string]interface{}{"name": "fixture", "version": "1"},
							"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
						},
					})
				case strings.Contains(string(body), "tools/list"):
					if mode == "method control timeout" {
						w.WriteHeader(http.StatusRequestTimeout)
					} else {
						w.WriteHeader(http.StatusUnauthorized)
					}
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			exec := mcpattack.NewBatchBypassExecutor(attack.RuleContext{ID: "mcp-jsonrpc-batch-bypass-001"})
			findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("failed check: findings=%+v, err=%v", findings, err)
			}
		})
	}
}

func TestBatchBypass_ExplicitProtocolRejectionIsClean(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !strings.HasPrefix(strings.TrimSpace(string(body)), "[") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": nil,
			"error": map[string]interface{}{"code": -32600, "message": "Invalid Request"},
		})
	}))
	defer srv.Close()

	if findings := runBatchBypass(t, srv); len(findings) != 0 {
		t.Fatalf("rejected batch: findings=%+v", findings)
	}
}
