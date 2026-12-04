package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

// nameSplitServer validates Mcp-Method so tests can isolate Mcp-Name behavior.
//
//	"validates" reject a missing or mismatched Mcp-Name with -32020
//	"ignores"   enforce presence but not value
//	"absent"    enforce neither header presence nor value
//	"nomethod"  answer -32601, so the method is not a surface here
func nameSplitServer(t *testing.T, nameMode string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		method, _ := body["method"].(string)
		params, _ := body["params"].(map[string]interface{})
		id := body["id"]
		w.Header().Set("Content-Type", "application/json")

		rpcErr := func(status, code int, msg string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"error": map[string]interface{}{"code": code, "message": msg},
			})
		}

		if method == "initialize" {
			rpcErr(http.StatusBadRequest, -32022, "UnsupportedProtocolVersion")
			return
		}
		meta, _ := params["_meta"].(map[string]interface{})
		version, _ := meta["io.modelcontextprotocol/protocolVersion"].(string)
		if r.Header.Get("MCP-Protocol-Version") != version {
			rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch: MCP-Protocol-Version")
			return
		}
		if version != "2026-07-28" {
			rpcErr(http.StatusBadRequest, -32022, "UnsupportedProtocolVersion")
			return
		}
		if h := r.Header.Get("Mcp-Method"); h != method {
			rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch: Mcp-Method")
			return
		}

		switch method {
		case "server/discover":
			caps := map[string]interface{}{
				"tools": map[string]interface{}{}, "resources": map[string]interface{}{},
			}
			if nameMode == "second-stale" || nameMode == "both-ignores" || nameMode == "both-stale" || nameMode == "mixed" {
				caps["prompts"] = map[string]interface{}{}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"supportedVersions": []string{"2026-07-28"},
					"capabilities":      caps,
				},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "echo"}}},
			})
		case "resources/read", "prompts/get":
			if nameMode == "nomethod" {
				rpcErr(http.StatusOK, -32601, "Method not found")
				return
			}
			subject, _ := params["uri"].(string)
			if subject == "" {
				subject, _ = params["name"].(string)
			}
			hdr := r.Header.Get("Mcp-Name")
			switch nameMode {
			case "validates":
				if hdr != subject {
					rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch: Mcp-Name")
					return
				}
			case "second-stale":
				if method == "prompts/get" {
					id = 99
				}
				if hdr != subject {
					rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch: Mcp-Name")
					return
				}
			case "ignores", "both-ignores", "both-stale", "mixed", "stale-control", "stale-error", "stale-result", "auth-mismatch", "generic-error":
				if nameMode == "both-stale" || (nameMode == "mixed" && method == "prompts/get") {
					id = 99
				}
				if nameMode == "stale-control" && hdr == subject {
					id = 99
					rpcErr(http.StatusOK, -32002, "Resource not found: "+subject)
					return
				}
				if hdr == "" { // presence enforced, value ignored
					rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch: Mcp-Name missing")
					return
				}
				if nameMode == "stale-error" || nameMode == "stale-result" {
					id = 99
				}
				if nameMode == "stale-result" {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": id, "result": map[string]interface{}{},
					})
					return
				}
				if nameMode == "auth-mismatch" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if nameMode == "generic-error" {
					rpcErr(http.StatusOK, -32002, "Permission denied")
					return
				}
			case "absent":
				// Neither presence nor value is enforced.
			}
			// Dispatched: the subject does not exist, so nothing was executed.
			rpcErr(http.StatusOK, -32002, "Resource not found: "+subject)
		default:
			rpcErr(http.StatusOK, -32601, "Method not found")
		}
	}))
}

func runSplitRule(t *testing.T, ts *httptest.Server) ([]attack.Finding, error) {
	t.Helper()
	return mcpattack.NewHeaderBodySplitExecutor(hbsRuleCtx()).
		Execute(context.Background(), ts.URL, testOpts())
}

// The gap this closes: Mcp-Method is validated perfectly, so the rule reported clean,
// while Mcp-Name is enforced for presence and not for value.
func TestSplit_McpNameValueNotValidated(t *testing.T) {
	ts := nameSplitServer(t, "ignores")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly the Mcp-Name finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != "medium" || f.Confidence != attack.RiskIndicator {
		t.Errorf("want medium/RiskIndicator, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Title, "Mcp-Name") {
		t.Errorf("the finding should name the header it is about, got %q", f.Title)
	}
	if !strings.Contains(f.Title, "2026-07-28 wire") {
		t.Errorf("a modern-wire finding should be labelled as such, got %q", f.Title)
	}
	if !strings.Contains(f.Evidence, "subject: nonexistent control") {
		t.Errorf("evidence should record the read-only control; got:\n%s", f.Evidence)
	}
}

func TestSplit_ReportsBothNameBearingReadMethods(t *testing.T) {
	ts := nameSplitServer(t, "both-ignores")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if err != nil || len(findings) != 3 {
		t.Fatalf("both named reads: findings=%+v err=%v", findings, err)
	}
	for i, method := range []string{"resources/read", "prompts/get"} {
		if !strings.Contains(findings[i].Evidence, "method: "+method) || findings[i].FingerprintKey != "name:"+method {
			t.Errorf("missing independent %s finding: %+v", method, findings[i])
		}
	}
	if findings[2].FingerprintKey != "name:malformed-encoding:prompts/get" {
		t.Fatalf("missing encoded-name finding: %+v", findings[2])
	}
}

func TestSplit_PreservesNameFindingWithIncompleteCompanion(t *testing.T) {
	ts := nameSplitServer(t, "mixed")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if len(findings) != 1 || findings[0].FingerprintKey != "name:resources/read" ||
		!errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "prompts/get") {
		t.Fatalf("partial named read coverage: findings=%+v err=%v", findings, err)
	}
}

func TestSplit_ReportsEveryIncompleteNameMethod(t *testing.T) {
	ts := nameSplitServer(t, "both-stale")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(err.Error(), "resources/read") || !strings.Contains(err.Error(), "prompts/get") {
		t.Fatalf("incomplete named reads: findings=%+v err=%v", findings, err)
	}
}

// A server that validates Mcp-Name against the body is clean, and must not be reported
// merely because the rule asked for a subject that does not exist.
func TestSplit_McpNameValidatedIsClean(t *testing.T) {
	ts := nameSplitServer(t, "validates")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if err != nil {
		t.Fatalf("a server validating both headers is a real clean result: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings, got %d: %+v", len(findings), findings)
	}
}

func TestSplit_McpNameUnansweredProbesAreIncomplete(t *testing.T) {
	for _, mode := range []string{"stale-control", "stale-error", "stale-result", "auth-mismatch", "generic-error"} {
		t.Run(mode, func(t *testing.T) {
			ts := nameSplitServer(t, mode)
			defer ts.Close()

			findings, err := runSplitRule(t, ts)
			if !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("unanswered Mcp-Name probe should be incomplete: %v", err)
			}
			if len(findings) != 0 {
				t.Errorf("unrelated response created a finding: %+v", findings)
			}
		})
	}
}

func TestSplit_McpNameLaterProbeIsNotMasked(t *testing.T) {
	ts := nameSplitServer(t, "second-stale")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("later Mcp-Name probe did not finish: findings=%+v err=%v", findings, err)
	}
	if !strings.Contains(err.Error(), "prompts/get") {
		t.Fatalf("missing later probe reason: %v", err)
	}
}

func TestSplit_McpNameMismatchWithoutPresenceEnforcementIsIndicator(t *testing.T) {
	ts := nameSplitServer(t, "absent")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 || findings[0].Confidence != attack.RiskIndicator ||
		findings[0].FingerprintKey != "name:resources/read" ||
		findings[1].FingerprintKey != "name:missing:resources/read" {
		t.Errorf("accepted mismatch and missing name must be indicators; got %d: %+v", len(findings), findings)
	}
}

func TestSplit_AdvertisedNameBearingMethodNotImplementedIsIncomplete(t *testing.T) {
	ts := nameSplitServer(t, "nomethod")
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("advertised resources/read was unavailable: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings, got %d: %+v", len(findings), findings)
	}
}

func TestSplit_EventsPollNameHeader(t *testing.T) {
	type pollCall struct{ name, header string }
	for _, tc := range []struct {
		mode       string
		findings   int
		incomplete bool
		polls      int
	}{
		{"strict", 0, false, 3},
		{"ignores", 2, false, 3},
		{"not-implemented", 0, true, 1},
		{"generic-error", 0, true, 1},
		{"unexpected-result", 0, true, 1},
		{"unadvertised", 0, false, 0},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			calls := make(chan pollCall, 4)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]interface{}
				_ = json.NewDecoder(r.Body).Decode(&body)
				method, _ := body["method"].(string)
				id := body["id"]
				w.Header().Set("Content-Type", "application/json")
				writeError := func(status, code int) {
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"error": map[string]interface{}{"code": code, "message": "error"},
					})
				}
				writeResult := func(result map[string]interface{}) {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": id, "result": result,
					})
				}
				if method == "initialize" {
					writeError(http.StatusBadRequest, -32022)
					return
				}
				params, _ := body["params"].(map[string]interface{})
				meta, _ := params["_meta"].(map[string]interface{})
				if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
					meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" ||
					r.Header.Get("Mcp-Method") != method {
					writeError(http.StatusBadRequest, -32020)
					return
				}
				switch method {
				case "server/discover":
					caps := map[string]interface{}{"tools": map[string]interface{}{}}
					if tc.mode != "unadvertised" {
						caps["extensions"] = map[string]interface{}{
							"io.modelcontextprotocol/events": map[string]interface{}{},
						}
					}
					writeResult(map[string]interface{}{
						"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "capabilities": caps,
					})
				case "tools/list":
					writeResult(map[string]interface{}{"resultType": "complete", "tools": []interface{}{}})
				case "events/poll":
					name, _ := params["name"].(string)
					header := r.Header.Get("Mcp-Name")
					calls <- pollCall{name, header}
					arguments, argsOK := params["arguments"].(map[string]interface{})
					_, hasCursor := params["cursor"]
					if !strings.HasPrefix(name, "batesian-missing-event-") ||
						!hasCursor || params["cursor"] != nil || !argsOK || len(arguments) != 0 {
						t.Errorf("unsafe Events control params: %+v", params)
					}
					if tc.mode == "strict" && header != name {
						writeError(http.StatusBadRequest, -32020)
						return
					}
					switch tc.mode {
					case "not-implemented":
						writeError(http.StatusOK, -32601)
					case "generic-error":
						writeError(http.StatusOK, -32002)
					case "unexpected-result":
						writeResult(map[string]interface{}{"resultType": "complete", "events": []interface{}{}})
					default:
						writeError(http.StatusOK, -32023)
					}
				default:
					writeError(http.StatusOK, -32601)
				}
			}))
			defer server.Close()

			findings, err := runSplitRule(t, server)
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			if len(calls) != tc.polls {
				t.Fatalf("events/poll calls=%d, want %d", len(calls), tc.polls)
			}
			if tc.polls == 3 {
				matched, mismatched, missing := <-calls, <-calls, <-calls
				if matched.name != mismatched.name || matched.header != matched.name ||
					mismatched.header != matched.name+"-different" || missing.name != matched.name || missing.header != "" {
					t.Fatalf("name comparison was not controlled: matched=%+v mismatched=%+v missing=%+v", matched, mismatched, missing)
				}
			}
			if tc.findings == 2 {
				if findings[0].FingerprintKey != "name:events/poll" ||
					findings[1].FingerprintKey != "name:missing:events/poll" ||
					strings.Contains(findings[0].Evidence+findings[1].Evidence, "batesian-missing-event-") {
					t.Fatalf("Events finding identity or evidence: %+v", findings)
				}
			}
		})
	}
}

// caseFoldServer validates the Mcp-Method value but compares it case-insensitively,
// which the binding forbids: header names are case-insensitive, header VALUES are not.
func caseFoldServer(t *testing.T, failFold bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		method, _ := body["method"].(string)
		id := body["id"]
		w.Header().Set("Content-Type", "application/json")

		write := func(result map[string]interface{}) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id, "result": result,
			})
		}
		rpcErr := func(status, code int, msg string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"error": map[string]interface{}{"code": code, "message": msg},
			})
		}

		if method == "initialize" {
			rpcErr(http.StatusBadRequest, -32022, "UnsupportedProtocolVersion")
			return
		}
		params, _ := body["params"].(map[string]interface{})
		meta, _ := params["_meta"].(map[string]interface{})
		version, _ := meta["io.modelcontextprotocol/protocolVersion"].(string)
		if r.Header.Get("MCP-Protocol-Version") != version {
			rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch: MCP-Protocol-Version")
			return
		}
		if version != "2026-07-28" {
			rpcErr(http.StatusBadRequest, -32022, "UnsupportedProtocolVersion")
			return
		}
		// The bug under test: compared with EqualFold rather than exactly.
		if !strings.EqualFold(r.Header.Get("Mcp-Method"), method) {
			rpcErr(http.StatusBadRequest, -32020, "HeaderMismatch")
			return
		}
		if failFold && r.Header.Get("Mcp-Method") == "TOOLS/LIST" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch method {
		case "server/discover":
			write(map[string]interface{}{
				"supportedVersions": []string{"2026-07-28"},
				"capabilities":      map[string]interface{}{"tools": map[string]interface{}{}},
			})
		case "tools/list":
			write(map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "echo"}}})
		default:
			rpcErr(http.StatusOK, -32601, "Method not found")
		}
	}))
}

// A server that rejects a plain mismatch looks compliant to the first three probes.
// Folding case is the narrower way to get it wrong, and an intermediary matching an
// exact method name is walked past by a different spelling of the same method.
func TestSplit_CaseFoldedMethodValueIsAFinding(t *testing.T) {
	ts := caseFoldServer(t, false)
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected the case-folding finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "case-insensitively") {
		t.Errorf("the finding should say the comparison folded case, got %q", findings[0].Title)
	}
	if findings[0].Confidence != attack.RiskIndicator || findings[0].Severity != "medium" {
		t.Errorf("case-folded mismatch must be a medium indicator: %+v", findings[0])
	}
}

func TestSplit_CaseFoldedMethodWithoutAnswerIsIncomplete(t *testing.T) {
	ts := caseFoldServer(t, true)
	defer ts.Close()

	findings, err := runSplitRule(t, ts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("case-folded probe did not finish: findings=%+v err=%v", findings, err)
	}
	if !strings.Contains(err.Error(), "case-folded Mcp-Method") {
		t.Fatalf("missing case-folded probe reason: %v", err)
	}
}
