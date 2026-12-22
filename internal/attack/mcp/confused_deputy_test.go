package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

func confusedDeputyRC() attack.RuleContext {
	return attack.RuleContext{
		ID:          "mcp-confused-deputy-001",
		Name:        "MCP OAuth Confused Deputy",
		Severity:    "high",
		Remediation: "Validate redirect_uri with exact string matching.",
	}
}

// confusedDeputyServer models an MCP OAuth authorization server. mode selects
// redirect_uri handling:
//   - "vulnerable":     /authorize redirects to ANY supplied redirect_uri
//   - "exact-match":    DCR accepts the off-origin redirect, but /authorize rejects
//     an unregistered redirect_uri (only the DCR-precondition indicator can fire)
//   - "dcr-restricted": DCR rejects an off-origin redirect (allowlist enforced)
//   - "not-oauth":      no authorization-server metadata
func confusedDeputyServer(mode string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		writeJSON := func(code int, v map[string]interface{}) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		switch {
		case r.URL.Path == "/.well-known/oauth-protected-resource":
			if mode == "not-oauth" {
				http.NotFound(w, r)
				return
			}
			writeJSON(http.StatusOK, map[string]interface{}{
				"resource": base, "authorization_servers": []string{base},
			})
		case r.URL.Path == "/.well-known/oauth-authorization-server":
			if mode == "not-oauth" {
				http.NotFound(w, r)
				return
			}
			registrationEndpoint := base + "/register"
			if mode == "dcr-disconnect" {
				registrationEndpoint += "?key=registration-secret"
			}
			writeJSON(http.StatusOK, map[string]interface{}{
				"issuer":                 base,
				"registration_endpoint":  registrationEndpoint,
				"authorization_endpoint": base + "/authorize",
				"token_endpoint":         base + "/token",
			})
		case r.URL.Path == "/register" && r.Method == http.MethodPost:
			if mode == "dcr-disconnect" {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["application_type"] != "web" {
				writeJSON(http.StatusBadRequest, map[string]interface{}{"error": "invalid_client_metadata"})
				return
			}
			redirects, _ := body["redirect_uris"].([]interface{})
			if mode == "dcr-restricted" && hasInvalidTLDRedirect(redirects) {
				writeJSON(http.StatusBadRequest, map[string]interface{}{"error": "invalid_redirect_uri"})
				return
			}
			if mode == "dcr-invalid-metadata" {
				writeJSON(http.StatusBadRequest, map[string]interface{}{"error": "invalid_client_metadata"})
				return
			}
			if mode == "dcr-generic-error" {
				writeJSON(http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
				return
			}
			registration := map[string]interface{}{"client_id": "cd-client-123"}
			if mode == "dcr-no-echo" {
				registration["note"] = redirects
			} else {
				registration["redirect_uris"] = redirects
			}
			writeJSON(http.StatusCreated, registration)
		case r.URL.Path == "/authorize" && r.Method == http.MethodGet:
			redirectURI := r.URL.Query().Get("redirect_uri")
			if mode == "authorize-stall" {
				<-r.Context().Done()
				return
			}
			if mode == "authorize-gateway" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if mode == "authorize-rate-limited" {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if mode == "authorize-disconnect" {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			if mode == "vulnerable" {
				// No exact-match: redirect to whatever was supplied.
				http.Redirect(w, r, redirectURI+"?code=private-canary", http.StatusFound)
				return
			}
			if mode == "login-redirect" {
				http.Redirect(w, r, base+"/login?session=private-canary", http.StatusFound)
				return
			}
			// exact-match / dcr-restricted: the probe's redirect_uri was never
			// registered for this client, so reject WITHOUT redirecting to it.
			writeJSON(http.StatusBadRequest, map[string]interface{}{"error": "invalid_request"})
		default:
			http.NotFound(w, r)
		}
	}))
}

func hasInvalidTLDRedirect(redirects []interface{}) bool {
	for _, ru := range redirects {
		if s, _ := ru.(string); strings.Contains(s, ".invalid") {
			return true
		}
	}
	return false
}

func runConfusedDeputy(t *testing.T, ts *httptest.Server) []attack.Finding {
	t.Helper()
	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(context.Background(), ts.URL, testOpts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return findings
}

// TestConfusedDeputy_Vulnerable: /authorize redirects to an unregistered
// off-origin redirect_uri. MUST fire confirmed/high.
func TestConfusedDeputy_Vulnerable(t *testing.T) {
	ts := confusedDeputyServer("vulnerable")
	defer ts.Close()

	findings := runConfusedDeputy(t, ts)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Confidence != attack.ConfirmedExploit || f.Severity != "high" {
		t.Errorf("want high/ConfirmedExploit, got %q/%q", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Title, "confused deputy") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	report, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(report), "private-canary") ||
		!strings.Contains(f.Evidence, "Location: matched unregistered host (value omitted)") {
		t.Fatalf("authorization redirect leaked or match evidence missing: %s", report)
	}
}

func TestConfusedDeputy_OtherRedirectOmitted(t *testing.T) {
	ts := confusedDeputyServer("login-redirect")
	defer ts.Close()
	findings := runConfusedDeputy(t, ts)
	if len(findings) != 1 || findings[0].Confidence != attack.RiskIndicator {
		t.Fatalf("findings=%+v", findings)
	}
	report, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(report), "private-canary") ||
		!strings.Contains(findings[0].Evidence, "Location: present (value omitted)") {
		t.Fatalf("authorization redirect leaked or status missing: %s", report)
	}
}

// TestConfusedDeputy_DCRPreconditionIsIndicator: DCR accepts the off-origin
// redirect but /authorize enforces exact match. Only the precondition indicator
// fires (medium/RiskIndicator).
func TestConfusedDeputy_DCRPreconditionIsIndicator(t *testing.T) {
	ts := confusedDeputyServer("exact-match")
	defer ts.Close()

	findings := runConfusedDeputy(t, ts)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one indicator finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Confidence != attack.RiskIndicator || findings[0].Severity != "medium" {
		t.Errorf("want medium/RiskIndicator, got %q/%q", findings[0].Severity, findings[0].Confidence)
	}
}

// TestConfusedDeputy_DCRRestricted: DCR rejects the off-origin redirect (the
// server enforces a redirect allowlist). The rule MUST stay silent.
func TestConfusedDeputy_DCRRestricted(t *testing.T) {
	ts := confusedDeputyServer("dcr-restricted")
	defer ts.Close()

	if findings := runConfusedDeputy(t, ts); len(findings) != 0 {
		t.Errorf("expected zero findings when DCR rejects an off-origin redirect, got %d: %+v", len(findings), findings)
	}
}

func TestConfusedDeputy_UnrelatedRegistrationErrorsAreIncomplete(t *testing.T) {
	for _, mode := range []string{"dcr-invalid-metadata", "dcr-generic-error"} {
		t.Run(mode, func(t *testing.T) {
			ts := confusedDeputyServer(mode)
			defer ts.Close()

			findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), ts.URL, testOpts())
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("registration did not test the redirect policy: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestConfusedDeputy_RegistrationErrorOmitsEndpointQuery(t *testing.T) {
	ts := confusedDeputyServer("dcr-disconnect")
	defer ts.Close()
	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), ts.URL, testOpts())
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("registration did not complete: findings=%+v err=%v", findings, err)
	}
	if strings.Contains(err.Error(), "registration-secret") {
		t.Fatalf("registration endpoint query in error: %v", err)
	}
}

func TestConfusedDeputy_UnansweredAuthorizationIsIncomplete(t *testing.T) {
	for _, mode := range []string{"authorize-gateway", "authorize-rate-limited", "authorize-disconnect"} {
		t.Run(mode, func(t *testing.T) {
			ts := confusedDeputyServer(mode)
			defer ts.Close()

			findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), ts.URL, testOpts())
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("authorization probe did not finish: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestConfusedDeputy_AuthorizationTimeout(t *testing.T) {
	ts := confusedDeputyServer("authorize-stall")
	defer ts.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	opts := testOpts()
	opts.TimeoutSeconds = 1
	start := time.Now()
	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(ctx, ts.URL, opts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("stalled authorization: findings=%+v err=%v", findings, err)
	}
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("authorization exceeded request timeout: %s", elapsed)
	}
}

func TestConfusedDeputy_RegistrationWithoutRedirectEchoIsIncomplete(t *testing.T) {
	ts := confusedDeputyServer("dcr-no-echo")
	defer ts.Close()

	findings, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).Execute(t.Context(), ts.URL, testOpts())
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("registration did not confirm the redirect: findings=%+v err=%v", findings, err)
	}
}

// TestConfusedDeputy_NotOAuth: no authorization-server metadata. The rule does
// not apply and MUST stay silent.
// An MCP server that exposes no OAuth surface is not applicable, which is a clean
// result. The fixture has to answer the handshake for that to be the case: a
// target where nothing answers was never tested (see the next test).
func TestConfusedDeputy_NotOAuth(t *testing.T) {
	ts, _ := mountedMCPServer(t)
	defer ts.Close()

	if findings := runConfusedDeputy(t, ts); len(findings) != 0 {
		t.Errorf("expected zero findings against a non-OAuth MCP server, got %d", len(findings))
	}
}

func TestConfusedDeputy_NothingReachableIsNotTested(t *testing.T) {
	ts := confusedDeputyServer("not-oauth") // 404s the OAuth documents and everything else
	defer ts.Close()

	_, err := mcpattack.NewConfusedDeputyExecutor(confusedDeputyRC()).
		Execute(context.Background(), ts.URL, testOpts())
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive when nothing answered, got err=%v", err)
	}
}
