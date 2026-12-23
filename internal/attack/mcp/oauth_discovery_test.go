package mcp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

func oauthDiscoveryServer(primaryStatus int, primaryBody string, fallbackStatus int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			http.NotFound(w, r)
		case "/.well-known/oauth-authorization-server":
			w.WriteHeader(primaryStatus)
			_, _ = w.Write([]byte(primaryBody))
		case "/.well-known/openid-configuration":
			if fallbackStatus != http.StatusOK {
				w.WriteHeader(fallbackStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "http://" + r.Host,
				"registration_endpoint":  "http://" + r.Host + "/register",
				"authorization_endpoint": "http://" + r.Host + "/authorize",
			})
		case "/register":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
		case "/mcp":
			if r.Header.Get("Authorization") != "" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var req struct {
				ID     any    `json:"id"`
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Method != "initialize" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"protocolVersion": "2025-11-25",
					"serverInfo":      map[string]string{"name": "test", "version": "1"},
					"capabilities":    map[string]any{},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func oauthDiscoveryRules() []struct {
	name string
	exec attack.Executor
} {
	return []struct {
		name string
		exec attack.Executor
	}{
		{"DCR", mcpattack.NewOAuthDCRExecutor(oauthRC())},
		{"metadata SSRF", mcpattack.NewOAuthMetadataSSRFExecutor(omRuleCtx())},
		{"confused deputy", mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC())},
		{"token replay", mcpattack.NewTokenReplayExecutor(tokenReplayRC())},
	}
}

func TestOAuthDiscovery_UnreadableMetadataIsIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		body           string
		fallbackStatus int
		wantPath       string
	}{
		{"gateway error", http.StatusBadGateway, "", http.StatusNotFound, "/.well-known/oauth-authorization-server"},
		{"authentication required", http.StatusUnauthorized, "", http.StatusNotFound, "/.well-known/oauth-authorization-server"},
		{"invalid document", http.StatusOK, "<html>unavailable</html>", http.StatusNotFound, "/.well-known/oauth-authorization-server"},
		{"unreadable fallback", http.StatusOK, `{"issuer":"https://issuer.example"}`, http.StatusBadGateway, "/.well-known/openid-configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := oauthDiscoveryServer(tc.status, tc.body, tc.fallbackStatus)
			defer srv.Close()
			for _, rule := range oauthDiscoveryRules() {
				if tc.name == "unreadable fallback" && rule.name == "token replay" {
					continue
				}
				t.Run(rule.name, func(t *testing.T) {
					findings, err := rule.exec.Execute(t.Context(), srv.URL, testOpts())
					if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
						!strings.Contains(err.Error(), tc.wantPath) {
						t.Fatalf("unreadable metadata must remain incomplete: findings=%+v err=%v", findings, err)
					}
				})
			}
		})
	}
}

func TestOAuthDiscovery_AbsentMetadataIsNotApplicable(t *testing.T) {
	srv := oauthDiscoveryServer(http.StatusNotFound, "", http.StatusNotFound)
	defer srv.Close()
	for _, rule := range oauthDiscoveryRules() {
		t.Run(rule.name, func(t *testing.T) {
			findings, err := rule.exec.Execute(t.Context(), srv.URL, testOpts())
			if len(findings) != 0 || err != nil {
				t.Fatalf("absent metadata on a reachable MCP server is not applicable: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestOAuthDiscovery_UsesReadableFallback(t *testing.T) {
	srv := oauthDiscoveryServer(http.StatusBadGateway, "", http.StatusOK)
	defer srv.Close()
	for _, rule := range oauthDiscoveryRules() {
		t.Run(rule.name, func(t *testing.T) {
			opts := testOpts()
			opts.MCPLegacyOAuthDiscovery = true
			opts.OOBListenerURL = "http://oob.batesian.invalid"
			findings, err := rule.exec.Execute(t.Context(), srv.URL, opts)
			if len(findings) != 0 {
				t.Fatalf("unexpected findings: %+v", findings)
			}
			if errors.Is(err, attack.ErrInconclusive) && strings.Contains(err.Error(), "OAuth metadata") {
				t.Fatalf("readable fallback was discarded: %v", err)
			}
			if rule.name == "metadata SSRF" {
				if !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "registration") {
					t.Fatalf("fallback must reach registration before reporting incomplete: %v", err)
				}
			} else if err != nil {
				t.Fatalf("readable fallback should reach the rule's probe: %v", err)
			}
		})
	}
}

func TestOAuthDiscovery_ProbesEachIssuer(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		name := "first issuer rejects registration"
		if accepted {
			name = "first issuer accepts registration"
		}
		t.Run(name, func(t *testing.T) {
			for _, rule := range oauthDiscoveryRules() {
				if rule.name == "token replay" {
					continue
				}
				t.Run(rule.name, func(t *testing.T) {
					var first, second atomic.Int32
					var srv *httptest.Server
					srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						base := srv.URL
						switch r.URL.Path {
						case "/mcp":
							w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp"`)
							w.WriteHeader(http.StatusUnauthorized)
						case "/.well-known/oauth-protected-resource/mcp":
							w.Header().Set("Content-Type", "application/json")
							_ = json.NewEncoder(w).Encode(map[string]any{
								"resource": base + "/mcp", "authorization_servers": []string{base + "/issuer-one", base + "/issuer-two"},
							})
						case "/.well-known/oauth-authorization-server/issuer-one", "/.well-known/oauth-authorization-server/issuer-two":
							issuer := base + strings.TrimPrefix(r.URL.Path, "/.well-known/oauth-authorization-server")
							suffix := strings.TrimPrefix(issuer, base+"/issuer-")
							w.Header().Set("Content-Type", "application/json")
							_ = json.NewEncoder(w).Encode(map[string]string{
								"issuer": issuer, "registration_endpoint": base + "/register-" + suffix,
								"authorization_endpoint": base + "/authorize-" + suffix,
							})
						case "/register-one", "/register-two":
							if r.URL.Path == "/register-one" {
								first.Add(1)
							} else {
								second.Add(1)
							}
							if !accepted && r.URL.Path == "/register-one" {
								w.WriteHeader(http.StatusBadRequest)
								_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
								return
							}
							var body map[string]any
							_ = json.NewDecoder(r.Body).Decode(&body)
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusCreated)
							_ = json.NewEncoder(w).Encode(map[string]any{
								"client_id": "test-client", "scope": "admin", "redirect_uris": body["redirect_uris"],
							})
						case "/authorize-one":
							w.WriteHeader(http.StatusBadRequest)
						default:
							http.NotFound(w, r)
						}
					}))
					defer srv.Close()
					opts := testOpts()
					opts.OOBListenerURL = "http://oob.batesian.invalid"
					opts.BindingState = &attack.BindingState{}
					opts.TargetState = &attack.TargetState{}
					findings, err := rule.exec.Execute(t.Context(), srv.URL+"/mcp", opts)
					if first.Load() != 1 || second.Load() != 1 {
						t.Fatalf("findings=%+v first=%d second=%d err=%v", findings, first.Load(), second.Load(), err)
					}
					wantFindings := 2
					if !accepted {
						wantFindings = 1
					}
					if len(findings) != wantFindings {
						t.Fatalf("findings=%+v, want %d", findings, wantFindings)
					}
					wantIncomplete := !accepted && rule.name == "metadata SSRF"
					if errors.Is(err, attack.ErrInconclusive) != wantIncomplete || (!wantIncomplete && err != nil) {
						t.Fatalf("unexpected coverage result: %v", err)
					}
					outcomes := opts.BindingState.Snapshot()
					if len(outcomes) != 2 || outcomes[1].Status != attack.BindingTested {
						t.Fatalf("issuer outcomes=%+v", outcomes)
					}
					if wantIncomplete && outcomes[0].Status != attack.BindingInconclusive {
						t.Fatalf("first issuer outcome=%+v", outcomes[0])
					}
					objects := opts.TargetState.Snapshot()
					if len(objects) != wantFindings {
						t.Fatalf("registrations=%+v, want %d", objects, wantFindings)
					}
					if len(objects) == 2 && (objects[0].Name == objects[1].Name || objects[0].Endpoint == objects[1].Endpoint) {
						t.Fatalf("issuers shared registration state: %+v", objects)
					}
				})
			}
		})
	}
}

func TestOAuthDiscovery_SkipsInvalidIssuerBeforeValid(t *testing.T) {
	var invalidReads, validRegistrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := srv.URL
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": base + "/mcp", "authorization_servers": []string{base + "/invalid?region=one", base + "/valid"},
			})
		case "/.well-known/oauth-authorization-server/invalid":
			invalidReads.Add(1)
		case "/.well-known/oauth-authorization-server/valid":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": base + "/valid", "registration_endpoint": base + "/register-valid",
			})
		case "/register-valid":
			validRegistrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	findings, err := mcpattack.NewOAuthDCRExecutor(oauthRC()).Execute(t.Context(), srv.URL+"/mcp", testOpts())
	if len(findings) != 0 || invalidReads.Load() != 0 || validRegistrations.Load() != 1 ||
		!errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "invalid or insecure") {
		t.Fatalf("findings=%+v invalid reads=%d valid registrations=%d err=%v",
			findings, invalidReads.Load(), validRegistrations.Load(), err)
	}
}

func TestOAuthDiscovery_DuplicateIssuerIsOneCoverageUnit(t *testing.T) {
	var registrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := srv.URL
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": base + "/mcp", "authorization_servers": []string{base + "/issuer", base + "/issuer"},
			})
		case "/.well-known/oauth-authorization-server/issuer":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": base + "/issuer", "registration_endpoint": base + "/register",
			})
		case "/register":
			registrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	findings, err := mcpattack.NewOAuthDCRExecutor(oauthRC()).Execute(t.Context(), srv.URL+"/mcp", testOpts())
	if len(findings) != 0 || err != nil || registrations.Load() != 1 {
		t.Fatalf("findings=%+v registrations=%d err=%v", findings, registrations.Load(), err)
	}
}

func TestOAuthDiscovery_CapsDistinctIssuers(t *testing.T) {
	var registrations [4]atomic.Int32
	var metadataReads [4]atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := srv.URL
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource/mcp":
			issuers := []string{base + "/issuer-1", base + "/issuer-2", base + "/issuer-3", base + "/issuer-4"}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": base + "/mcp", "authorization_servers": issuers})
		default:
			for i := range registrations {
				n := strconv.Itoa(i + 1)
				if r.URL.Path == "/.well-known/oauth-authorization-server/issuer-"+n {
					metadataReads[i].Add(1)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer": base + "/issuer-" + n, "registration_endpoint": base + "/register-" + n,
					})
					return
				}
				if r.URL.Path == "/register-"+n {
					registrations[i].Add(1)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	opts := testOpts()
	opts.BindingState = &attack.BindingState{}
	findings, err := mcpattack.NewOAuthDCRExecutor(oauthRC()).Execute(t.Context(), srv.URL+"/mcp", opts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	for i := range registrations {
		want := int32(1)
		if i == 3 {
			want = 0
		}
		if registrations[i].Load() != want {
			t.Fatalf("issuer %d registrations=%d, want %d", i+1, registrations[i].Load(), want)
		}
		if metadataReads[i].Load() != want {
			t.Fatalf("issuer %d metadata reads=%d, want %d", i+1, metadataReads[i].Load(), want)
		}
	}
	outcomes := opts.BindingState.Snapshot()
	if len(outcomes) != 4 || outcomes[3].Status != attack.BindingNotAttempted {
		t.Fatalf("issuer outcomes=%+v", outcomes)
	}
}

func TestOAuthDiscovery_RequiresApprovedIssuerOrigin(t *testing.T) {
	var metadataReads, registrations atomic.Int32
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			metadataReads.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": issuer.URL, "registration_endpoint": issuer.URL + "/register",
			})
		case "/register":
			registrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()
	var resource *httptest.Server
	resource = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+resource.URL+`/.well-known/oauth-protected-resource/mcp"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": resource.URL + "/mcp", "authorization_servers": []string{issuer.URL},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer resource.Close()

	opts := testOpts()
	opts.BindingState = &attack.BindingState{}
	_, err := mcpattack.NewOAuthDCRExecutor(oauthRC()).Execute(t.Context(), resource.URL+"/mcp", opts)
	if !errors.Is(err, attack.ErrInconclusive) || metadataReads.Load() != 0 || registrations.Load() != 0 {
		t.Fatalf("unapproved issuer was contacted: metadata=%d registrations=%d err=%v", metadataReads.Load(), registrations.Load(), err)
	}
	outcomes := opts.BindingState.Snapshot()
	if len(outcomes) != 1 || outcomes[0].Status != attack.BindingInconclusive {
		t.Fatalf("unapproved issuer outcomes=%+v", outcomes)
	}
	opts.OAuthOrigins = []string{issuer.URL}
	_, err = mcpattack.NewOAuthDCRExecutor(oauthRC()).Execute(t.Context(), resource.URL+"/mcp", opts)
	if err != nil || metadataReads.Load() != 1 || registrations.Load() != 1 {
		t.Fatalf("approved issuer was not probed: metadata=%d registrations=%d err=%v", metadataReads.Load(), registrations.Load(), err)
	}
}

func TestOAuthDiscovery_FallbackRequiresLegacyMCPGate(t *testing.T) {
	for _, tc := range []struct {
		name          string
		version       string
		optIn         bool
		registrations int32
	}{
		{name: "unrelated OAuth server"},
		{name: "modern MCP", version: "2025-11-25"},
		{name: "legacy MCP", version: "2025-03-26", registrations: 1},
		{name: "explicit legacy opt-in", optIn: true, registrations: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var registrations atomic.Int32
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/oauth-authorization-server":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer": srv.URL, "registration_endpoint": srv.URL + "/register",
					})
				case "/register":
					registrations.Add(1)
					w.WriteHeader(http.StatusBadRequest)
				case "/mcp":
					if tc.version == "" {
						http.NotFound(w, r)
						return
					}
					if r.Header.Get("Authorization") != "Bearer owner-token" {
						w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					var req struct {
						ID int `json:"id"`
					}
					_ = json.NewDecoder(r.Body).Decode(&req)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": map[string]any{
							"protocolVersion": tc.version,
							"capabilities":    map[string]any{},
							"serverInfo":      map[string]string{"name": "fixture", "version": "1"},
						},
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			opts := attack.Options{Token: "owner-token", MCPLegacyOAuthDiscovery: tc.optIn}
			findings, err := mcpattack.NewOAuthDCRExecutor(oauthRC()).Execute(t.Context(), srv.URL+"/mcp", opts)
			if len(findings) != 0 || registrations.Load() != tc.registrations {
				t.Fatalf("findings=%+v registrations=%d, want %d", findings, registrations.Load(), tc.registrations)
			}
			if tc.registrations == 0 && !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("unbound OAuth server must be inconclusive, got %v", err)
			}
			if tc.registrations != 0 && err != nil {
				t.Fatalf("verified fallback failed: %v", err)
			}
			if tc.name == "unrelated OAuth server" {
				for _, rule := range oauthDiscoveryRules() {
					if rule.name == "DCR" || rule.name == "token replay" {
						continue
					}
					findings, err := rule.exec.Execute(t.Context(), srv.URL+"/mcp", opts)
					if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || registrations.Load() != 0 {
						t.Fatalf("%s used an unrelated authorization server: findings=%+v err=%v registrations=%d",
							rule.name, findings, err, registrations.Load())
					}
				}
			}
		})
	}
}

func TestOAuthDiscovery_RejectsMismatchedFallbackIssuer(t *testing.T) {
	var registrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL + "/other", "registration_endpoint": srv.URL + "/register",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/register":
			registrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, rule := range oauthDiscoveryRules() {
		if rule.name == "token replay" {
			continue
		}
		t.Run(rule.name, func(t *testing.T) {
			findings, err := rule.exec.Execute(t.Context(), srv.URL, testOpts())
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "issuer") {
				t.Fatalf("mismatched issuer was accepted: findings=%+v err=%v", findings, err)
			}
		})
	}
	if registrations.Load() != 0 {
		t.Fatalf("untrusted metadata reached registration %d times", registrations.Load())
	}
}

func TestOAuthDiscovery_UsesRootAfterInvalidPathIssuer(t *testing.T) {
	var registrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/mcp":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL + "/wrong", "registration_endpoint": srv.URL + "/register",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL, "registration_endpoint": srv.URL + "/register",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/register":
			registrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	opts := testOpts()
	opts.MCPLegacyOAuthDiscovery = true
	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), srv.URL+"/mcp", opts)
	if len(findings) != 0 || err != nil || registrations.Load() != 1 {
		t.Fatalf("valid root issuer was not reached: findings=%+v registrations=%d err=%v", findings, registrations.Load(), err)
	}
}

func TestOAuthDiscovery_PathIssuerDoesNotUseRootMetadata(t *testing.T) {
	var rootReads atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-protected-resource/mcp" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"resource": srv.URL + "/mcp", "authorization_servers": []string{srv.URL + "/issuer"},
			})
			return
		}
		if r.URL.Path == "/.well-known/oauth-authorization-server" {
			rootReads.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL + "/issuer", "registration_endpoint": srv.URL + "/register",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), srv.URL+"/mcp", testOpts())
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || rootReads.Load() != 0 {
		t.Fatalf("path issuer used root metadata: findings=%+v rootReads=%d err=%v", findings, rootReads.Load(), err)
	}
}

func TestOAuthDiscovery_UnboundResourceDoesNotReachRegistration(t *testing.T) {
	var registrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"resource": srv.URL + "/mcp", "authorization_servers": []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL, "registration_endpoint": srv.URL + "/register",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/register":
			registrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		case "/mcp":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), srv.URL, testOpts())
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || registrations.Load() != 0 {
		t.Fatalf("unbound resource metadata reached registration: findings=%+v registrations=%d err=%v",
			findings, registrations.Load(), err)
	}
}

func TestOAuthDiscovery_UsesRootAfterInvalidPathResource(t *testing.T) {
	for _, tc := range []struct {
		name, resourcePath, issuerPath string
		status                         int
	}{
		{"unbound", "", "", http.StatusOK},
		{"non-OK", "/mcp", "/wrong", http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var registrations atomic.Int32
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/oauth-protected-resource/mcp":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"resource": srv.URL + tc.resourcePath, "authorization_servers": []string{srv.URL + tc.issuerPath},
					})
				case "/.well-known/oauth-protected-resource":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"resource": srv.URL, "authorization_servers": []string{srv.URL},
					})
				case "/.well-known/oauth-authorization-server":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer": srv.URL, "registration_endpoint": srv.URL + "/register",
						"authorization_endpoint": srv.URL + "/authorize",
					})
				case "/register":
					registrations.Add(1)
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), srv.URL, testOpts())
			if len(findings) != 0 || err != nil || registrations.Load() != 1 {
				t.Fatalf("valid root resource was not used: findings=%+v registrations=%d err=%v", findings, registrations.Load(), err)
			}
		})
	}
}

func TestOAuthDiscovery_UsesOIDCAfterNonOKIssuerMetadata(t *testing.T) {
	var registrations, wrongRegistrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL, "registration_endpoint": srv.URL + "/wrong",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL, "registration_endpoint": srv.URL + "/register",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/register", "/wrong":
			if r.URL.Path == "/register" {
				registrations.Add(1)
			} else {
				wrongRegistrations.Add(1)
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_redirect_uri"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	opts := testOpts()
	opts.MCPLegacyOAuthDiscovery = true
	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), srv.URL, opts)
	if len(findings) != 0 || err != nil || registrations.Load() != 1 || wrongRegistrations.Load() != 0 {
		t.Fatalf("invalid issuer metadata was used: findings=%+v registrations=%d wrong=%d err=%v",
			findings, registrations.Load(), wrongRegistrations.Load(), err)
	}
}

func TestOAuthDiscovery_RejectsNonOKChallengeMetadata(t *testing.T) {
	var registrations atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+srv.URL+`/prm"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/prm":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"resource": srv.URL + "/mcp", "authorization_servers": []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": srv.URL, "registration_endpoint": srv.URL + "/register",
				"authorization_endpoint": srv.URL + "/authorize",
			})
		case "/register":
			registrations.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), srv.URL, testOpts())
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || registrations.Load() != 0 {
		t.Fatalf("non-200 challenge metadata was used: findings=%+v registrations=%d err=%v",
			findings, registrations.Load(), err)
	}
}
