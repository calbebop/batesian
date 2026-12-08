package a2a_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/attack/a2a"
)

// tenantOf maps fixture credentials and routing headers to a tenant.
func tenantOf(r *http.Request) string {
	switch r.Header.Get("X-API-Key") {
	case "key-a":
		return "A"
	case "key-b":
		return "B"
	}
	switch r.Header.Get("Authorization") {
	case "Bearer tok-a":
		return "A"
	case "Bearer tok-b":
		return "B"
	default:
		return ""
	}
}

// tenantServer builds a two-tenant A2A test server. mode selects the posture:
//   - "vulnerable": authenticated GetTask ignores tenant ownership (cross reads leak)
//   - "secure":     GetTask returns a task only to its owning tenant
//   - "open":       no authentication at all (anyone creates and reads)
func tenantServer(mode string) *httptest.Server {
	return tenantServerWithCard(mode, "")
}

func tenantServerWithCard(mode, cardMode string) *httptest.Server {
	var mu sync.Mutex
	owner := map[string]string{} // taskID -> owning tenant
	probeText := map[string]string{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" && cardMode != "" {
			interfaces := []map[string]string{{"url": "http://" + r.Host + "/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}}
			switch cardMode {
			case "dual":
				interfaces = append(interfaces, map[string]string{"url": "http://" + r.Host + "/", "protocolBinding": "JSONRPC", "protocolVersion": "0.3"})
			case "split":
				interfaces = append(interfaces, map[string]string{"url": "http://" + r.Host + "/legacy", "protocolBinding": "JSONRPC", "protocolVersion": "0.3"})
			case "scoped":
				interfaces = append(interfaces, map[string]string{"url": "http://" + r.Host + "/", "protocolBinding": "JSONRPC", "protocolVersion": "0.3", "tenant": "A"})
			case "dual-scoped", "single-scoped", "mixed-scoped", "mixed-open":
				interfaces[0]["tenant"] = "A"
				if cardMode != "single-scoped" {
					interfaces = append(interfaces, map[string]string{"url": "http://" + r.Host + "/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": "B"})
				}
				if cardMode == "mixed-scoped" || cardMode == "mixed-open" {
					interfaces = append(interfaces, map[string]string{"url": "http://" + r.Host + "/", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"})
				}
			}
			writeJSON(w, map[string]any{"name": "Tenant agent", "supportedInterfaces": interfaces})
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		req := readBody(r)
		method, _ := req["method"].(string)
		id := req["id"]
		params, _ := req["params"].(map[string]interface{})
		tenant := tenantOf(r)
		if cardMode == "dual-scoped" || cardMode == "single-scoped" || cardMode == "mixed-scoped" {
			if method == "message/send" || method == "tasks/get" {
				rpcErr(w, id, -32601, "Method not found")
				return
			}
			if method == "SendMessage" && params["tenant"] != tenant {
				rpcErr(w, id, -32001, "Tenant not found")
				return
			}
		}
		if strings.HasPrefix(mode, "version-") {
			if method == "GetTask" || method == "SendMessage" {
				if r.Header.Get("A2A-Version") != "1.0" {
					rpcErr(w, id, -32601, "Method not found")
					return
				}
			} else if r.Header.Get("A2A-Version") != "" {
				rpcErr(w, id, -32601, "Method not found")
				return
			}
		}

		switch method {
		case "SendMessage", "message/send":
			if method == "SendMessage" && mode == "v1-create-unavailable" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if method == "SendMessage" && mode == "legacy-only" {
				rpcErr(w, id, -32601, "Method not found")
				return
			}
			if mode != "open" && tenant == "" {
				rpcErr(w, id, -32600, "authentication required") // creation is auth-gated
				return
			}
			tn := tenant
			if tn == "" {
				tn = "anon"
			}
			taskID := "task-" + tn + "-1"
			if mode == "same-id" {
				taskID = "task-shared"
			}
			mu.Lock()
			owner[taskID] = tn
			probeText[taskID] = rpcMessageText(req)
			mu.Unlock()
			taskResult(w, id, taskID, "ctx-"+tn)
		case "GetTask", "tasks/get":
			taskID, _ := params["id"].(string)
			mu.Lock()
			own := owner[taskID]
			text := probeText[taskID]
			mu.Unlock()
			if (cardMode == "dual-scoped" || cardMode == "single-scoped" || cardMode == "mixed-scoped") && params["tenant"] != own {
				rpcErr(w, id, -32001, "Tenant not found")
				return
			}
			if own == "" {
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			if strings.HasPrefix(mode, "version-") {
				switch {
				case tenant == "":
					if mode == "version-public" && method == "tasks/get" {
						taskWithHistory(w, id, taskID, "ctx-"+own, text)
					} else if mode == "version-anon-redacted" && method == "tasks/get" {
						taskResult(w, id, taskID, "ctx-"+own)
					} else {
						rpcErr(w, id, -32001, "Task not found")
					}
				case tenant == own && method == "GetTask" && mode == "version-owner-redacted":
					taskResult(w, id, taskID, "ctx-"+own)
				case tenant == own:
					taskWithHistory(w, id, taskID, "ctx-"+own, text)
				case method == "GetTask" && mode == "version-v1-redacted":
					taskResult(w, id, taskID, "ctx-"+own)
				case method == "GetTask" && mode == "version-v1-error":
					w.WriteHeader(http.StatusServiceUnavailable)
				case method == "GetTask":
					rpcErr(w, id, -32001, "Task not found")
				case mode == "version-wrong-task":
					taskWithHistory(w, id, "other-task", "ctx-"+own, text)
				default:
					taskWithHistory(w, id, taskID, "ctx-"+own, text)
				}
				return
			}
			requestID, _ := id.(string)
			if strings.HasPrefix(requestID, "batesian-mt-get-") {
				if mode == "wrong-anon-error" && tenant == "" {
					rpcErr(w, "other-request", -32600, "authentication required")
					return
				}
				if tenant != "" && tenant != own {
					switch mode {
					case "wrong-cross-result":
						taskWithHistory(w, "other-request", taskID, "ctx-"+own, text)
						return
					case "wrong-cross-v1-result":
						if method == "GetTask" {
							taskWithHistory(w, "other-request", taskID, "ctx-"+own, text)
							return
						}
					case "wrong-cross-error":
						rpcErr(w, "other-request", -32001, "Task not found")
						return
					}
				}
			}
			if mode == "anon-read-error" && tenant == "" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if mode == "cross-read-service-error" && tenant != "" && tenant != own {
				w.WriteHeader(http.StatusServiceUnavailable)
				rpcErr(w, id, -32001, "Task not found")
				return
			}
			if mode == "one-direction-error" && tenant == "B" && own == "A" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if mode == "one-read-error" {
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
				} else if tenant == "B" && own == "A" {
					w.WriteHeader(http.StatusServiceUnavailable)
				} else if tenant != own {
					rpcErr(w, id, -32001, "task not found")
				} else {
					taskWithHistory(w, id, taskID, "ctx-"+own, text)
				}
				return
			}
			if mode == "owner-redacted" && tenant == "A" && own == "A" {
				taskResult(w, id, taskID, "ctx-"+own)
				return
			}
			switch mode {
			case "open":
				taskWithHistory(w, id, taskID, "ctx-"+own, text)
			case "secure":
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				if tenant != own {
					rpcErr(w, id, -32001, "task not found") // tenant-bound
					return
				}
				taskWithHistory(w, id, taskID, "ctx-"+own, text)
			default: // vulnerable
				if tenant == "" {
					if mode == "anon-redacted" {
						taskResult(w, id, taskID, "ctx-"+own)
						return
					}
					if mode == "anon-a-only" && own == "A" {
						taskWithHistory(w, id, taskID, "ctx-"+own, text)
						return
					}
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				if mode == "redacted" || (mode == "hybrid" && method == "GetTask") {
					taskResult(w, id, taskID, "ctx-"+own)
					return
				}
				if mode == "unrelated" {
					text = "other text"
				}
				if mode == "vulnerable" {
					text += " server-private-canary"
				}
				taskWithHistory(w, id, taskID, "ctx-"+own, text)
			}
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
}

func tenantPrincipals() []attack.Principal {
	return []attack.Principal{
		{Name: "tenant-a", Token: "tok-a", Tenant: "A"},
		{Name: "tenant-b", Token: "tok-b", Tenant: "B"},
	}
}

func assertOpaqueTaskFinding(t *testing.T, finding attack.Finding, values ...string) {
	t.Helper()
	report := fmt.Sprint(finding)
	for _, value := range values {
		if value != "" && strings.Contains(report, value) {
			t.Fatalf("finding includes task data %q: %+v", value, finding)
		}
	}
}

func mtOpts(principals ...attack.Principal) attack.Options {
	return attack.Options{TimeoutSeconds: 5, Principals: principals}
}

// TestMultiTenant_Vulnerable: authenticated GetTask ignores tenant ownership, so
// each tenant can read the other's task. The rule MUST fire (confirmed) in both
// directions.
func TestMultiTenant_Vulnerable(t *testing.T) {
	ts := tenantServer("vulnerable")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected cross-tenant leak in both directions (2 findings), got %d: %+v", len(findings), findings)
	}
	assertUniqueFindingIdentities(t, findings)
	for _, f := range findings {
		if f.Confidence != attack.ConfirmedExploit {
			t.Errorf("want ConfirmedExploit, got %q", f.Confidence)
		}
		if f.Severity != "high" {
			t.Errorf("want high severity, got %q", f.Severity)
		}
		if len(f.Chain) != 3 || f.Chain[2].Outcome == "" {
			t.Errorf("expected a 3-hop provenance chain, got %+v", f.Chain)
		}
		if !strings.Contains(f.Evidence, "owner task and probe text: matched") ||
			!strings.Contains(f.Evidence, "matched task content omitted") ||
			strings.Contains(f.Description+f.Evidence, "server-private-canary") {
			t.Errorf("task response leaked into finding: %+v", f)
		}
		assertOpaqueTaskFinding(t, f, "task-A-1", "task-B-1", "batesian mt probe")
	}
}

func TestMultiTenantOwnerReadbackRequired(t *testing.T) {
	ts := tenantServer("owner-redacted")
	defer ts.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).Execute(t.Context(), ts.URL,
		mtOpts(tenantPrincipals()...))
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(err.Error(), "owner read of A") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestMultiTenantDistinctTaskIDsRequired(t *testing.T) {
	ts := tenantServer("same-id")
	defer ts.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).Execute(t.Context(), ts.URL,
		mtOpts(tenantPrincipals()...))
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(err.Error(), "same task ID") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestMultiTenantSharedJSONRPCTenantURL(t *testing.T) {
	for _, tc := range []struct {
		name, mode, cardMode string
		findings             int
		inconclusive         bool
	}{
		{"protected", "secure", "dual-scoped", 0, false},
		{"vulnerable", "vulnerable", "dual-scoped", 2, false},
		{"single route", "vulnerable", "single-scoped", 1, true},
		{"single public route", "open", "single-scoped", 0, true},
		{"mixed routes", "vulnerable", "mixed-scoped", 2, true},
		{"mixed independent routes", "vulnerable", "mixed-open", 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := tenantServerWithCard(tc.mode, tc.cardMode)
			defer server.Close()
			findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).Execute(t.Context(), server.URL,
				mtOpts(tenantPrincipals()...))
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			assertUniqueFindingIdentities(t, findings)
			if tc.cardMode == "single-scoped" && len(findings) > 0 {
				if findings[0].Confidence != attack.RiskIndicator || findings[0].Severity != "medium" ||
					!strings.Contains(findings[0].Evidence, "reader own-route control: unavailable") {
					t.Fatalf("single-route finding overstated its controls: %+v", findings[0])
				}
			}
		})
	}
}

func TestMultiTenantChecksEachAdvertisedJSONRPCURL(t *testing.T) {
	secure := tenantServer("secure")
	defer secure.Close()
	leaky := tenantServer("vulnerable")
	defer leaky.Close()
	secureURL, _ := url.Parse(secure.URL)
	leakyURL, _ := url.Parse(leaky.URL)
	secureProxy := httputil.NewSingleHostReverseProxy(secureURL)
	leakyProxy := httputil.NewSingleHostReverseProxy(leakyURL)
	var cardServer *httptest.Server
	cardServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/agent-card.json":
			writeJSON(w, map[string]any{"supportedInterfaces": []any{
				map[string]string{"url": cardServer.URL + "/secure", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
				map[string]string{"url": cardServer.URL + "/leaky", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
			}})
		case "/secure", "/leaky":
			proxy := secureProxy
			if r.URL.Path == "/leaky" {
				proxy = leakyProxy
			}
			r.URL.Path, r.URL.RawPath = "/", ""
			proxy.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cardServer.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).Execute(t.Context(), cardServer.URL,
		mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	for _, finding := range findings {
		if !strings.Contains(finding.TargetURL, "/leaky") {
			t.Fatalf("finding came from the protected route: %+v", finding)
		}
	}
}

func TestMultiTenant_PartialTaskCreationRetainsFindings(t *testing.T) {
	ts := tenantServer("v1-create-unavailable")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 2 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want two findings and incomplete v1 task setup, got findings=%+v err=%v", findings, err)
	}
}

func TestMultiTenant_UnsupportedWireIsNotPartial(t *testing.T) {
	ts := tenantServer("legacy-only")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 2 || err != nil {
		t.Fatalf("want two findings without an incomplete unsupported wire, got findings=%+v err=%v", findings, err)
	}
}

func TestMultiTenant_HeaderScopedPrincipals(t *testing.T) {
	ts := tenantServer("vulnerable")
	defer ts.Close()
	principals := []attack.Principal{
		{Name: "tenant-a", Tenant: "A", Headers: map[string]string{"X-API-Key": "key-a"}},
		{Name: "tenant-b", Tenant: "B", Headers: map[string]string{"X-API-Key": "key-b"}},
	}
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(principals...))
	if err != nil || len(findings) != 2 {
		t.Fatalf("want two confirmed cross-tenant reads, got findings=%+v err=%v", findings, err)
	}
}

func TestMultiTenant_UnjudgedReadsAreInconclusive(t *testing.T) {
	for _, mode := range []string{"redacted", "unrelated", "one-read-error", "anon-read-error", "cross-read-service-error"} {
		t.Run(mode, func(t *testing.T) {
			ts := tenantServer(mode)
			defer ts.Close()
			findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("want no finding and inconclusive result, got %d findings, err=%v", len(findings), err)
			}
		})
	}
}

func TestMultiTenant_MismatchedReadRepliesAreIncomplete(t *testing.T) {
	for _, mode := range []string{"wrong-cross-result", "wrong-cross-error", "wrong-anon-error"} {
		t.Run(mode, func(t *testing.T) {
			srv := tenantServer(mode)
			defer srv.Close()
			findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
				Execute(context.Background(), srv.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("mismatched reply must not establish a comparison: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestMultiTenant_MismatchedV1ReplyRetainsLegacyFinding(t *testing.T) {
	srv := tenantServer("wrong-cross-v1-result")
	defer srv.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), srv.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 2 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want two legacy findings and incomplete v1 reads, got findings=%+v err=%v", findings, err)
	}
}

func TestMultiTenant_RetainsFindingWhenOtherDirectionFails(t *testing.T) {
	ts := tenantServer("one-direction-error")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "B reading A") {
		t.Fatalf("one cross-tenant leak and one unreadable comparison must both survive: findings=%+v err=%v", findings, err)
	}
	full := tenantServer("vulnerable")
	defer full.Close()
	baseline, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), full.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(baseline) != 2 {
		t.Fatalf("baseline findings=%+v err=%v", baseline, err)
	}
	if findings[0].FingerprintKey == "" ||
		findings[0].FingerprintKey != baseline[0].FingerprintKey && findings[0].FingerprintKey != baseline[1].FingerprintKey {
		t.Fatalf("remaining direction changed identity: partial=%+v baseline=%+v", findings, baseline)
	}
}

func TestMultiTenant_LegacyReadAfterRedactedV1(t *testing.T) {
	ts := tenantServer("hybrid")
	defer ts.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 2 {
		t.Fatalf("want two legacy read findings, got %d findings, err=%v", len(findings), err)
	}
	for _, finding := range findings {
		if !strings.Contains(finding.Evidence, "method: tasks/get") {
			t.Errorf("expected legacy method in evidence: %s", finding.Evidence)
		}
	}
}

func TestMultiTenant_VersionAttribution(t *testing.T) {
	for _, tc := range []struct {
		name, mode, card string
		wantVersion      bool
		wantFindings     int
		wantIncomplete   bool
	}{
		{"dual advertised versions", "version-denied", "dual", true, 2, false},
		{"unadvertised legacy version", "version-denied", "single", false, 2, false},
		{"versions on different URLs", "version-denied", "split", false, 2, true},
		{"tenant scoped route", "version-denied", "scoped", false, 2, false},
		{"v1 redacted rather than denied", "version-v1-redacted", "dual", false, 2, false},
		{"v1 read unresolved", "version-v1-error", "dual", false, 2, true},
		{"owner v1 read redacted", "version-owner-redacted", "dual", false, 2, false},
		{"anonymous v0.3 read redacted", "version-anon-redacted", "dual", false, 2, false},
		{"v0.3 returns another task", "version-wrong-task", "dual", false, 0, true},
		{"legacy task public", "version-public", "dual", false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := tenantServerWithCard(tc.mode, tc.card)
			defer ts.Close()
			principals := tenantPrincipals()
			principals[0].Headers = map[string]string{"A2A-Version": "9.9"}
			principals[1].Headers = map[string]string{"a2a-version": "9.9"}
			findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
				Execute(t.Context(), ts.URL, mtOpts(principals...))
			if len(findings) != tc.wantFindings || errors.Is(err, attack.ErrInconclusive) != tc.wantIncomplete {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			for _, finding := range findings {
				versioned := strings.Contains(finding.Title, "v0.3 task read bypasses v1")
				if versioned != tc.wantVersion {
					t.Errorf("version attribution=%v, want %v: %+v", versioned, tc.wantVersion, finding)
				}
				if versioned && (!strings.Contains(finding.Evidence, "reader v1.0 GetTask: denied") ||
					!strings.Contains(finding.Evidence, "reader v0.3 tasks/get: granted") ||
					!strings.Contains(finding.Evidence, "anonymous v0.3 tasks/get: denied")) {
					t.Errorf("missing version controls: %+v", finding)
				}
				assertOpaqueTaskFinding(t, finding, "task-A-1", "task-B-1", "batesian mt probe")
			}
		})
	}
}

func TestMultiTenant_AnonymousStubDoesNotSuppressCrossTenantLeak(t *testing.T) {
	ts := tenantServer("anon-redacted")
	defer ts.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 2 {
		t.Fatalf("want two cross-tenant findings, got %d findings, err=%v", len(findings), err)
	}
}

func TestMultiTenant_AnonymousDisclosureSuppressesOnlyThatTask(t *testing.T) {
	ts := tenantServer("anon-a-only")
	defer ts.Close()
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 1 {
		t.Fatalf("want one cross-tenant finding, got %d findings, err=%v", len(findings), err)
	}
	if !strings.Contains(findings[0].Evidence, "owner: tenant-b (tenant B)") {
		t.Errorf("expected only B's task: %s", findings[0].Evidence)
	}
	assertOpaqueTaskFinding(t, findings[0], "task-A-1", "task-B-1", "batesian mt probe")
}

// TestMultiTenant_Secure: GetTask is tenant-bound (cross reads rejected -32001).
// The rule MUST stay silent.
func TestMultiTenant_Secure(t *testing.T) {
	ts := tenantServer("secure")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against tenant-bound server, got %d: %+v", len(findings), findings)
	}
}

// TestMultiTenant_OpenServerIsNotIsolationBreach: the server enforces no auth at
// all, so an unauthenticated read of A's task succeeds. That is task-idor / open
// territory, not a tenant-isolation breach. The rule MUST stay silent (the
// open-server discriminator suppresses it).
func TestMultiTenant_OpenServerIsNotIsolationBreach(t *testing.T) {
	ts := tenantServer("open")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against a fully-open server, got %d: %+v", len(findings), findings)
	}
}

// TestMultiTenant_RequiresTwoPrincipals: with fewer than two principals the rule
// cannot establish two tenants and MUST clean-skip.
func TestMultiTenant_RequiresTwoPrincipals(t *testing.T) {
	ts := tenantServer("vulnerable")
	defer ts.Close()

	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()[:1]...))
	// A rule that sends no packets has not tested anything. This used to assert
	// err == nil, which under the project's convention means "tested, and the target
	// is secure" - about a deliberately vulnerable fixture, with zero requests sent.
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("one principal cannot exercise a cross-principal rule; want ErrInconclusive, got %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings, got %d", len(findings))
	}
}

// TestMultiTenant_SameTokenSkips: two principals sharing a token are the same
// identity and cannot demonstrate isolation; the rule MUST clean-skip.
func TestMultiTenant_SameTokenSkips(t *testing.T) {
	ts := tenantServer("vulnerable")
	defer ts.Close()

	same := []attack.Principal{
		{Name: "tenant-a", Token: "tok-a", Tenant: "A"},
		{Name: "tenant-b", Token: "tok-a", Tenant: "B"},
	}
	findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(same...))
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("two principals sharing a token are one identity, so there is no boundary to "+
			"cross; want ErrInconclusive, got %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings, got %d", len(findings))
	}
}

func TestMultiTenant_RequiresDistinctTenantLabels(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tenant string
	}{
		{"missing", ""},
		{"whitespace", "  "},
		{"same", "A"},
		{"same with padding", " A "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			principals := tenantPrincipals()
			principals[1].Tenant = tc.tenant
			findings, err := a2a.NewMultiTenantIsolationExecutor(testRuleCtx()).
				Execute(context.Background(), "http://127.0.0.1:1", mtOpts(principals...))
			if !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("want ErrInconclusive before network access, got %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("want no finding, got %d", len(findings))
			}
		})
	}
}
