package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

func sfRuleCtx() attack.RuleContext {
	return attack.RuleContext{ID: "mcp-session-fixation-001", Name: "MCP Session Fixation", Severity: "high", Remediation: "Mint server-side."}
}

func writeInitResult(w http.ResponseWriter, id interface{}) {
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]interface{}{
			"protocolVersion": "2025-03-26",
			"serverInfo":      map[string]interface{}{"name": "fixation-fixture", "version": "1.0"},
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
		},
	})
}

func writeToolsResult(w http.ResponseWriter, id interface{}) {
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]interface{}{
			"tools": []interface{}{map[string]interface{}{"name": "echo", "description": "echo"}},
		},
	})
}

// fixationServer models an MCP Streamable HTTP server. mode selects the posture:
//   - "fixable":      adopts a client-supplied Mcp-Session-Id; rejects unknown ids (404)
//   - "server-minted": ignores the supplied id and mints its own; rejects unknown ids
//   - "sessionless":  does not track sessions at all (accepts any id, never 404)
//   - "rejects-seeded": refuses an initialize that carries a client-chosen id,
//     which is what the reference implementation does and what this rule tests
//     for. A plain initialize on the same endpoint still succeeds.
func fixationServer(t *testing.T, mode string, onDelete ...func(string)) *httptest.Server {
	t.Helper()
	mode, response, _ := strings.Cut(mode, ":")
	var mu sync.Mutex
	valid := map[string]bool{}
	counter := 0

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		supplied := r.Header.Get("Mcp-Session-Id")
		if r.Method == http.MethodDelete {
			mu.Lock()
			delete(valid, supplied)
			mu.Unlock()
			for _, notify := range onDelete {
				notify(supplied)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		method, _ := req["method"].(string)
		id := req["id"]
		w.Header().Set("Content-Type", "application/json")

		switch method {
		case "initialize":
			if supplied != "" && mode == "seeded-502" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if supplied != "" && (mode == "seeded-rpc-error" || mode == "seeded-session-backend-error") {
				message := "temporary failure"
				if mode == "seeded-session-backend-error" {
					message = "session store unavailable"
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": id,
					"error": map[string]interface{}{"code": -32603, "message": message},
				})
				return
			}
			sid := ""
			switch mode {
			case "rejects-seeded":
				if supplied != "" {
					// Byte-for-byte what @modelcontextprotocol/server-everything
					// answers a seeded initialize.
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": nil,
						"error": map[string]interface{}{
							"code": -32000, "message": "Bad Request: No valid session ID provided",
						},
					})
					return
				}
				counter++
				sid = fmt.Sprintf("srv-%d", counter)
			case "fixable", "notify-502", "notify-rpc-error", "followup-plain-200", "followup-wrong-id", "followup-rpc-error",
				"followup-null", "followup-empty-result", "control-null", "control-empty-result",
				"cross-principal-502", "cross-principal-plain-200", "cross-principal-refused", "cross-principal-empty-result":
				if supplied != "" {
					sid = supplied // VULNERABLE: trusts the client-chosen id
				} else {
					counter++
					sid = fmt.Sprintf("srv-%d", counter)
				}
			case "sessionless":
				sid = "" // no session tracking
			default: // server-minted
				counter++
				sid = fmt.Sprintf("srv-%d", counter)
			}
			if sid != "" {
				mu.Lock()
				valid[sid] = true
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", sid)
			}
			writeInitResult(w, id)
		case "notifications/initialized":
			if strings.HasPrefix(supplied, "batesian-fixed-") {
				if mode == "notify-502" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if mode == "notify-rpc-error" {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "error": map[string]interface{}{"code": -32603, "message": "not initialized"},
					})
					return
				}
			}
			if got := r.Header.Get("Mcp-Protocol-Version"); got != "2025-03-26" {
				t.Errorf("initialized version = %q, want 2025-03-26", got)
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if r.Header.Get("Mcp-Protocol-Version") != "2025-03-26" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			known := valid[supplied]
			mu.Unlock()
			stage, shape, _ := strings.Cut(response, "-")
			if stage == "followup" && known && strings.HasPrefix(supplied, "batesian-fixed-") || stage == "control" && !known {
				switch shape {
				case "401":
					w.WriteHeader(http.StatusUnauthorized)
				case "403":
					w.WriteHeader(http.StatusForbidden)
				case "404":
					w.WriteHeader(http.StatusNotFound)
				case "session-error", "rpc-auth":
					message := "Unauthorized"
					if shape == "session-error" {
						w.WriteHeader(http.StatusUnauthorized)
						message = "Unknown session"
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id,
						"error": map[string]interface{}{"code": -32000, "message": message}})
				default:
					t.Errorf("unknown response shape %q", shape)
				}
				return
			}
			if (mode == "followup-null" || mode == "followup-empty-result") && known && strings.HasPrefix(supplied, "batesian-fixed-") ||
				(mode == "control-null" || mode == "control-empty-result") && !known ||
				mode == "cross-principal-empty-result" && r.Header.Get("Authorization") == "Bearer victim-token" {
				var result interface{} = map[string]interface{}{}
				if mode == "followup-null" || mode == "control-null" {
					result = nil
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
				return
			}
			if r.Header.Get("Authorization") == "Bearer victim-token" {
				switch mode {
				case "cross-principal-502":
					w.WriteHeader(http.StatusBadGateway)
					return
				case "cross-principal-plain-200":
					_, _ = w.Write([]byte("ok"))
					return
				case "cross-principal-refused":
					switch response {
					case "rpc-auth", "rpc-auth-400":
						status := http.StatusOK
						if response == "rpc-auth-400" {
							status = http.StatusBadRequest
						}
						writeSessionError(w, status, -32001, id, "Permission denied")
					case "401":
						w.WriteHeader(http.StatusUnauthorized)
					default:
						w.WriteHeader(http.StatusForbidden)
					}
					return
				}
			}
			if mode == "sessionless" {
				if response == "length-limit" && len(supplied) > 28 || response == "prefix-limit" && !strings.HasPrefix(supplied, "batesian-fixed-") {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeToolsResult(w, id) // accepts regardless of session
				return
			}
			if !known {
				w.WriteHeader(http.StatusNotFound) // spec: unknown session => 404
				return
			}
			if strings.HasPrefix(supplied, "batesian-fixed-") {
				switch mode {
				case "followup-plain-200":
					_, _ = w.Write([]byte("ok"))
					return
				case "followup-wrong-id":
					writeToolsResult(w, 99)
					return
				case "followup-rpc-error":
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"error": map[string]interface{}{"code": -32603, "message": "backend unavailable"},
					})
					return
				}
			}
			writeToolsResult(w, id)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// TestSessionFixation_Confirmed: the server adopts the client-supplied id and
// rejects an un-initialized id. The rule MUST fire (confirmed, high) with a
// 3-hop provenance chain.
func TestSessionFixation_Confirmed(t *testing.T) {
	srv := fixationServer(t, "fixable")
	defer srv.Close()

	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
		Execute(context.Background(), srv.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 fixation finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Confidence != attack.ConfirmedExploit || f.Severity != "high" {
		t.Errorf("want high/ConfirmedExploit, got %q/%q", f.Severity, f.Confidence)
	}
	if len(f.Chain) != 3 {
		t.Errorf("expected a 3-hop chain (no second principal), got %d: %+v", len(f.Chain), f.Chain)
	}
}

// TestSessionFixation_ServerMinted: the server mints its own session id and
// ignores the client-supplied one. The rule MUST stay silent.
func TestSessionFixation_ServerMinted(t *testing.T) {
	srv := fixationServer(t, "server-minted")
	defer srv.Close()

	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
		Execute(context.Background(), srv.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against a server-minted session id, got %d: %+v", len(findings), findings)
	}
}

// TestSessionFixation_SessionlessIsNotFixation: the server tracks no sessions at
// all (accepts any id). That is a different posture, not fixation. The rule MUST
// stay silent (the control discriminator suppresses it).
func TestSessionFixation_SessionlessIsNotFixation(t *testing.T) {
	srv := fixationServer(t, "sessionless")
	defer srv.Close()

	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
		Execute(context.Background(), srv.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against a sessionless server, got %d: %+v", len(findings), findings)
	}
}

// TestSessionFixation_NotMCPServer: a non-MCP server yields no findings.
//
// This is the boundary the fix below must not erase. Refusing the seeded id and
// not being an MCP server at all look identical from the seeded handshake alone,
// and only the second is untested.
func TestSessionFixation_NotMCPServer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	assertInconclusive(t, mcpattack.NewSessionFixationExecutor(sfRuleCtx()), srv.URL, testOpts())
}

// TestSessionFixation_RejectsSeededSessionIsClean: a server that refuses an
// initialize carrying a client-chosen session id is doing the right thing, and
// the rule must report a clean pass.
//
// The rule used to use the seeded handshake as its only reachability probe, so
// this refusal read as "no MCP server here" and the rule reported inconclusive
// against every server that implements the defence. The reference
// implementation is one of them.
func TestSessionFixation_RejectsSeededSessionIsClean(t *testing.T) {
	srv := fixationServer(t, "rejects-seeded")
	defer srv.Close()

	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
		Execute(context.Background(), srv.URL, testOpts())
	if err != nil {
		t.Fatalf("expected a clean pass, got err=%v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings against a server that rejects the seeded id, got %d: %+v", len(findings), findings)
	}
}

func TestSessionFixation_IncompleteSeededHandshake(t *testing.T) {
	for _, tt := range []struct {
		mode   string
		reason string
	}{
		{"seeded-502", "initialize with a client-chosen session id"},
		{"seeded-rpc-error", "initialize with a client-chosen session id"},
		{"seeded-session-backend-error", "initialize with a client-chosen session id"},
		{"notify-502", "notifications/initialized"},
		{"notify-rpc-error", "notifications/initialized"},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			srv := fixationServer(t, tt.mode)
			defer srv.Close()

			findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
				Execute(context.Background(), srv.URL, testOpts())
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("expected incomplete without findings, got findings=%v err=%v", findings, err)
			}
			if !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("missing failed step %q in %v", tt.reason, err)
			}
		})
	}
}

// TestSessionFixation_CrossPrincipal: with a second principal configured the
// rule adds a 4th provenance hop proving the pre-seeded session is borrowable
// across principals.
func TestSessionFixation_CrossPrincipal(t *testing.T) {
	srv := fixationServer(t, "fixable")
	defer srv.Close()

	opts := testOpts()
	opts.Principals = []attack.Principal{
		{Name: "attacker", Token: ""},
		{Name: "victim", Token: "victim-token"},
	}
	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
		Execute(context.Background(), srv.URL, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if len(findings[0].Chain) != 4 {
		t.Errorf("expected a 4-hop chain with the cross-principal borrow, got %d: %+v", len(findings[0].Chain), findings[0].Chain)
	}
	if findings[0].Chain[3].Principal != "victim" {
		t.Errorf("expected hop 4 by principal 'victim', got %q", findings[0].Chain[3].Principal)
	}
}

func TestSessionFixation_UnjudgedFollowUp(t *testing.T) {
	for _, tt := range []struct {
		mode   string
		reason string
	}{
		{"followup-plain-200", "follow-up call"},
		{"followup-wrong-id", "follow-up call"},
		{"followup-rpc-error", "follow-up call"},
		{"followup-null", "follow-up call"},
		{"followup-empty-result", "follow-up call"},
		{"control-null", "never-initialized control"},
		{"control-empty-result", "never-initialized control"},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			srv := fixationServer(t, tt.mode)
			defer srv.Close()

			findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
				Execute(context.Background(), srv.URL, testOpts())
			if strings.HasPrefix(tt.mode, "control-") {
				assertSessionRisk(t, findings, err, tt.reason)
			} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("want incomplete %s without findings, got findings=%+v err=%v", tt.reason, findings, err)
			}
		})
	}
}

func TestSessionFixation_ComparableControlIDs(t *testing.T) {
	for _, response := range []string{"length-limit", "prefix-limit"} {
		t.Run(response, func(t *testing.T) {
			srv := fixationServer(t, "sessionless:"+response)
			defer srv.Close()
			findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
				Execute(context.Background(), srv.URL, testOpts())
			if err != nil || len(findings) != 0 {
				t.Fatalf("header validation is not session fixation: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestSessionFixation_AuthRefusalDoesNotJudgeSession(t *testing.T) {
	for _, tc := range []struct {
		response string
		reason   string
	}{
		{"followup-401", "follow-up call"},
		{"followup-403", "follow-up call"},
		{"followup-rpc-auth", "follow-up call"},
		{"followup-404", ""},
		{"followup-session-error", ""},
		{"control-401", "never-initialized control"},
		{"control-403", "never-initialized control"},
		{"control-rpc-auth", "never-initialized control"},
	} {
		t.Run(tc.response, func(t *testing.T) {
			srv := fixationServer(t, "fixable:"+tc.response)
			defer srv.Close()
			bb := attack.NewBlackboard()
			defer bb.Close()
			opts := testOpts()
			opts.Token = "operator-token"
			findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
				ExecuteChained(context.Background(), srv.URL, opts, bb)
			if strings.HasPrefix(tc.response, "control-") {
				if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit ||
					findings[0].Severity != "high" {
					t.Fatalf("same-credential control refusal must confirm: findings=%+v err=%v", findings, err)
				}
				if _, ok := bb.First(attack.ArtifactSession); !ok {
					t.Fatal("confirmed session was not published")
				}
				return
			} else if tc.reason != "" {
				if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("unobserved session acceptance: findings=%+v err=%v", findings, err)
				}
			} else if err != nil || len(findings) != 0 {
				t.Fatalf("explicit session refusal must be clean: findings=%+v err=%v", findings, err)
			}
			if _, ok := bb.First(attack.ArtifactSession); ok {
				t.Fatal("unconfirmed session must not be published")
			}
		})
	}
}

func TestSessionFixation_UnjudgedCrossPrincipal(t *testing.T) {
	for _, mode := range []string{"cross-principal-502", "cross-principal-plain-200", "cross-principal-empty-result"} {
		t.Run(mode, func(t *testing.T) {
			srv := fixationServer(t, mode)
			defer srv.Close()

			opts := testOpts()
			opts.Principals = []attack.Principal{{Name: "victim", Token: "victim-token"}}
			findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
				Execute(context.Background(), srv.URL, opts)
			if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("want partial fixation finding, got findings=%+v err=%v", findings, err)
			}
			if findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" ||
				len(findings[0].Chain) != 3 || !strings.Contains(findings[0].Evidence, "cross-principal borrow (victim): unobserved") {
				t.Fatalf("cross-principal borrow was not established: %+v", findings[0])
			}
		})
	}
}

func TestSessionFixation_RefusedCrossPrincipal(t *testing.T) {
	for _, status := range []string{"401", "403", "rpc-auth", "rpc-auth-400"} {
		t.Run(status, func(t *testing.T) {
			srv := fixationServer(t, "cross-principal-refused:"+status)
			defer srv.Close()

			opts := testOpts()
			opts.Principals = []attack.Principal{{Name: "victim", Token: "victim-token"}}
			findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
				Execute(context.Background(), srv.URL, opts)
			if err != nil || len(findings) != 1 {
				t.Fatalf("want fixation finding with refused cross-principal check, got findings=%+v err=%v", findings, err)
			}
			if findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" ||
				len(findings[0].Chain) != 3 || !strings.Contains(findings[0].Evidence, "cross-principal borrow (victim): refused") {
				t.Fatalf("cross-principal refusal was not recorded: %+v", findings[0])
			}
		})
	}
}

func TestSessionFixation_ClosesPublishedSessionAfterChaining(t *testing.T) {
	for _, chained := range []bool{false, true} {
		t.Run(fmt.Sprint(chained), func(t *testing.T) {
			var mu sync.Mutex
			var closed []string
			srv := fixationServer(t, "fixable", func(id string) {
				mu.Lock()
				closed = append(closed, id)
				mu.Unlock()
			})
			defer srv.Close()
			exec := mcpattack.NewSessionFixationExecutor(sfRuleCtx())
			var bb *attack.Blackboard
			var findings []attack.Finding
			var err error
			if chained {
				bb = attack.NewBlackboard()
				findings, err = exec.ExecuteChained(context.Background(), srv.URL, testOpts(), bb)
			} else {
				findings, err = exec.Execute(context.Background(), srv.URL, testOpts())
			}
			if err != nil || len(findings) != 1 {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			mu.Lock()
			before := append([]string(nil), closed...)
			mu.Unlock()
			if chained {
				if len(before) != 1 || before[0] != "srv-1" {
					t.Fatalf("before blackboard close: %v", before)
				}
				artifact, ok := bb.First(attack.ArtifactSession)
				if !ok || artifact.Value == "" {
					t.Fatalf("missing published session: %+v", artifact)
				}
				reported, err := json.Marshal(findings[0])
				if err != nil || strings.Contains(string(reported), artifact.Value) {
					t.Fatalf("finding exposed the live session ID: %s, err=%v", reported, err)
				}
				bb.Close()
				bb.Close()
				mu.Lock()
				after := append([]string(nil), closed...)
				mu.Unlock()
				if len(after) != 2 || after[1] != artifact.Value {
					t.Fatalf("after blackboard close: %v, artifact=%s", after, artifact.Value)
				}
			} else if len(before) != 2 || before[0] != "srv-1" || !strings.HasPrefix(before[1], "batesian-fixed-") {
				t.Fatalf("after direct execute: %v", before)
			} else {
				reported, err := json.Marshal(findings[0])
				if err != nil || strings.Contains(string(reported), before[1]) {
					t.Fatalf("finding exposed the live session ID: %s, err=%v", reported, err)
				}
			}
		})
	}
}

func TestSessionFixation_IncompleteControlNeedsEcho(t *testing.T) {
	type controlCase struct {
		status  int
		message string
	}
	cases := []controlCase{{200, ""}, {429, ""}, {503, ""}, {-32603, ""}}
	for _, auth := range sessionAuthRefusalCases {
		if !auth.refused {
			for _, status := range []int{200, 400} {
				cases = append(cases, controlCase{status, auth.message})
			}
		}
	}
	for _, mode := range []string{"fixable", "sessionless"} {
		for _, tc := range cases {
			status := tc.status
			t.Run(fmt.Sprintf("%s/%d/%s", mode, status, tc.message), func(t *testing.T) {
				base := fixationServer(t, mode)
				defer base.Close()
				chosen := ""
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					sid := r.Header.Get("Mcp-Session-Id")
					if req["method"] == "initialize" && sid != "" {
						chosen = sid
					}
					if req["method"] != "tools/list" || sid == chosen {
						return false
					}
					if tc.message != "" {
						writeSessionError(w, status, -32000, req["id"], tc.message)
						return true
					}
					if status == -32603 {
						writeSessionError(w, http.StatusOK, -32603, req["id"], "tool registry not initialized")
						return true
					}
					w.WriteHeader(status)
					if status == 200 {
						_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": req["id"], "result": nil})
					}
					return true
				})
				defer srv.Close()
				bb := attack.NewBlackboard()
				defer bb.Close()
				findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
					ExecuteChained(context.Background(), srv.URL, testOpts(), bb)
				if mode == "fixable" {
					assertSessionRisk(t, findings, err, "never-initialized control")
				} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("no echo means no suspicious observation: findings=%+v err=%v", findings, err)
				}
				if _, ok := bb.First(attack.ArtifactSession); ok {
					t.Fatal("unfinished control must not publish a session")
				}
			})
		}
	}
}

func TestSessionFixation_SessionRefusalResponses(t *testing.T) {
	for _, stage := range []string{"initialize", "followup", "control"} {
		for _, tc := range []struct {
			name    string
			status  int
			code    int
			id      interface{}
			message string
			refused bool
		}{
			{"python-missing", 400, -32600, "server-error", "Bad Request: Missing session ID", true},
			{"typescript-uninitialized", 400, -32000, nil, "Bad Request: Server not initialized", true},
			{"typescript-header", 400, -32000, nil, "Bad Request: Mcp-Session-Id header is required", true},
			{"other-id", 400, -32600, "other-error", "Bad Request: Missing session ID", false},
			{"matching", 400, -32000, "match", "Unknown session", true},
			{"session-timed-out", 200, -32000, "match", "Session not found or timed out", true},
			{"invalid-session-timed-out", 400, -32000, "match", "Invalid session: session timed out", true},
			{"session-timed-out-internal", 200, -32603, "match", "Invalid session: session timed out", false},
			{"null-id", 400, -32000, nil, "Unknown session", true},
			{"missing-id", 400, -32000, "omit", "Unknown session", true},
			{"null-id-200", 200, -32000, nil, "Session is not initialized", true},
			{"wrong-id", 400, -32000, 99, "Unknown session", false},
			{"wrong-id-200", 200, -32000, 99, "Unknown session", false},
			{"internal-error", 200, -32603, "match", "Session not initialized", false},
			{"not-found-internal", 404, -32603, "match", "Internal error", true},
			{"not-found-auth-outage", 404, -32603, "match", "Authorization service unavailable", true},
			{"backend-error", 400, -32000, "match", "tool registry not initialized", false},
			{"timeout", 408, -32000, "match", "Unknown session", false},
			{"rate-limit", 429, -32000, "match", "Unknown session", false},
			{"server-error", 503, -32000, "match", "Unknown session", false},
		} {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				base := fixationServer(t, "fixable")
				defer base.Close()
				chosen := ""
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					sid := r.Header.Get("Mcp-Session-Id")
					if req["method"] == "initialize" && sid != "" {
						chosen = sid
					}
					if (stage != "initialize" || req["method"] != "initialize" || sid == "") &&
						(stage != "followup" || req["method"] != "tools/list" || sid != chosen) &&
						(stage != "control" || req["method"] != "tools/list" || sid == chosen) {
						return false
					}
					id := tc.id
					if id == "match" {
						id = req["id"]
					}
					body := map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"error": map[string]interface{}{"code": tc.code, "message": tc.message},
					}
					if id == "omit" {
						delete(body, "id")
					}
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(body)
					return true
				})
				defer srv.Close()
				bb := attack.NewBlackboard()
				defer bb.Close()
				findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
					ExecuteChained(context.Background(), srv.URL, testOpts(), bb)
				confirmed := stage == "control" && tc.refused
				if confirmed {
					if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
						t.Fatalf("completed refusal must confirm: findings=%+v err=%v", findings, err)
					}
				} else if tc.refused {
					if err != nil || len(findings) != 0 {
						t.Fatalf("refused chosen session must be clean: findings=%+v err=%v", findings, err)
					}
				} else if stage == "control" {
					assertSessionRisk(t, findings, err, "never-initialized control")
				} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("unjudged response must stay incomplete: findings=%+v err=%v", findings, err)
				}
				if _, ok := bb.First(attack.ArtifactSession); ok != confirmed {
					t.Fatalf("session publication = %v, want %v", ok, confirmed)
				}
			})
		}
	}
}

func TestSessionFixation_InternalCrossPrincipalIsInconclusive(t *testing.T) {
	type errorCase struct {
		code    int
		message string
	}
	cases := []errorCase{
		{-32603, "Authorization service unavailable"},
		{-32603, "Permission denied"},
	}
	for _, auth := range sessionAuthRefusalCases {
		if !auth.refused {
			cases = append(cases, errorCase{-32000, auth.message})
		}
	}
	for _, tc := range cases {
		for _, status := range []int{400, 200, 401, 403, 404} {
			t.Run(fmt.Sprintf("%d/%d/%s", status, tc.code, tc.message), func(t *testing.T) {
				base := fixationServer(t, "fixable")
				defer base.Close()
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					if req["method"] != "tools/list" || r.Header.Get("Authorization") != "Bearer victim-token" {
						return false
					}
					writeSessionError(w, status, tc.code, req["id"], tc.message)
					return true
				})
				defer srv.Close()
				opts := testOpts()
				opts.Principals = []attack.Principal{{Name: "victim", Token: "victim-token"}}
				findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).Execute(context.Background(), srv.URL, opts)
				outcome := "unobserved"
				if status == 401 || status == 403 || status == 404 && tc.code != -32603 {
					outcome = "refused"
					if err != nil {
						t.Fatalf("HTTP auth denial must complete the borrow check: %v", err)
					}
				} else if !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("internal cross-principal error must stay inconclusive: %v", err)
				}
				if len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" ||
					len(findings[0].Chain) != 3 || !strings.Contains(findings[0].Evidence, "cross-principal borrow (victim): "+outcome) {
					t.Fatalf("base fixation finding must retain the borrow outcome: %+v", findings)
				}
			})
		}
	}
}

func TestSessionFixation_CrossPrincipalAuthMustMatch(t *testing.T) {
	base := fixationServer(t, "fixable")
	defer base.Close()
	srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
		if req["method"] != "tools/list" || r.Header.Get("Authorization") != "Bearer victim-token" {
			return false
		}
		writeSessionError(w, http.StatusOK, -32001, 99, "Permission denied")
		return true
	})
	defer srv.Close()
	opts := testOpts()
	opts.Principals = []attack.Principal{{Name: "victim", Token: "victim-token"}}
	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).Execute(context.Background(), srv.URL, opts)
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(findings[0].Evidence, "cross-principal borrow (victim): unobserved") {
		t.Fatalf("mismatched auth error is not a completed denial: findings=%+v err=%v", findings, err)
	}
}

func TestSessionFixation_PlainTextInitializeRefusal(t *testing.T) {
	base := fixationServer(t, "fixable")
	defer base.Close()
	seededCalls := 0
	srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
		if !strings.HasPrefix(r.Header.Get("Mcp-Session-Id"), "batesian-fixed-") || r.Method == http.MethodDelete {
			return false
		}
		seededCalls++
		if req["method"] != "initialize" {
			t.Errorf("refused initialize must stop before %v", req["method"])
		}
		http.Error(w, "No valid session ID provided", http.StatusBadRequest)
		return true
	})
	defer srv.Close()
	bb := attack.NewBlackboard()
	defer bb.Close()
	findings, err := mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
		ExecuteChained(context.Background(), srv.URL, testOpts(), bb)
	if err != nil || len(findings) != 0 || seededCalls != 1 {
		t.Fatalf("plain-text refusal must be clean: findings=%+v err=%v calls=%d", findings, err, seededCalls)
	}
	if _, ok := bb.First(attack.ArtifactSession); ok {
		t.Fatal("refused session must not be published")
	}
}
