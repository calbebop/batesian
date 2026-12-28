package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	a2aattack "github.com/calbebop/batesian/internal/attack/a2a"
)

func hostInjectCard(url string) map[string]interface{} {
	return map[string]interface{}{
		"name":               "Test Agent",
		"description":        "Test agent",
		"privateNote":        "server-private-canary",
		"version":            "0.3.0",
		"url":                url,
		"capabilities":       map[string]interface{}{},
		"defaultInputModes":  []string{"text/plain"},
		"defaultOutputModes": []string{"text/plain"},
		"skills":             []interface{}{},
	}
}

func hostInjectModernCard(url string) map[string]interface{} {
	card := hostInjectCard(url)
	delete(card, "url")
	card["version"] = "1.0.0"
	card["supportedInterfaces"] = []map[string]string{{
		"url": url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0",
	}}
	card["skills"] = []map[string]interface{}{{
		"id": "test", "name": "Test", "description": "Test skill", "tags": []string{"test"},
	}}
	return card
}

func TestWellKnownHostInject_XForwardedHostReflected(t *testing.T) {
	// Server reflects X-Forwarded-Host into the agent card url field.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		card := hostInjectModernCard("http://" + host + "/")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(card)
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected at least one finding for server that reflects X-Forwarded-Host")
	}
	for _, f := range findings {
		if f.Severity != "high" {
			t.Errorf("expected high severity, got %s", f.Severity)
		}
		if f.Confidence != attack.RiskIndicator {
			t.Errorf("expected RiskIndicator, got %v", f.Confidence)
		}
		if strings.Contains(f.Description+f.Evidence, "server-private-canary") ||
			!strings.Contains(f.Evidence, "card content omitted") {
			t.Errorf("agent card content leaked into finding: %+v", f)
		}
	}
}

func TestWellKnownHostInject_OmitsScanToken(t *testing.T) {
	var tokenSent atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			tokenSent.Store(true)
		}
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		_ = json.NewEncoder(w).Encode(hostInjectModernCard("http://" + host + "/"))
	}))
	defer srv.Close()

	findings, err := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{
		ID: "a2a-wellknown-hostinject-001",
	}).Execute(t.Context(), srv.URL, attack.Options{TimeoutSeconds: 5, Token: "scan-secret"})
	if err != nil || len(findings) == 0 || tokenSent.Load() {
		t.Fatalf("want reflection findings without sending the scan token: findings=%+v err=%v tokenSent=%t",
			findings, err, tokenSent.Load())
	}
}

func TestWellKnownHostInject_ProtectedCardIsIncomplete(t *testing.T) {
	var requests, tokenSent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") == "Bearer scan-secret" {
			tokenSent.Add(1)
			_ = json.NewEncoder(w).Encode(hostInjectModernCard("https://agent.example.com/"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	findings, err := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{
		ID: "a2a-wellknown-hostinject-001",
	}).Execute(t.Context(), srv.URL, attack.Options{TimeoutSeconds: 5, Token: "scan-secret"})
	if requests.Load() == 0 || tokenSent.Load() != 0 || len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want incomplete anonymous probes without sending the scan token: findings=%+v err=%v requests=%d tokenSent=%d",
			findings, err, requests.Load(), tokenSent.Load())
	}
}

func TestWellKnownHostInject_PrefersHigherSeverityAcrossCardPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" && r.URL.Path != "/.well-known/agent.json" {
			http.NotFound(w, r)
			return
		}
		card := hostInjectCard("https://agent.example.com/a2a")
		if host := r.Header.Get("X-Forwarded-Host"); host != "" {
			card["description"] = host
			if r.URL.Path == "/.well-known/agent.json" {
				card["description"] = "https://" + host + "/"
			}
		}
		writeJSON(w, card)
	}))
	defer srv.Close()

	findings, err := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{
		ID: "a2a-wellknown-hostinject-001",
	}).Execute(t.Context(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil || len(findings) != 1 {
		t.Fatalf("expected one deduplicated reflection: findings=%+v err=%v", findings, err)
	}
	if findings[0].Severity != "high" || findings[0].TargetURL != srv.URL+"/.well-known/agent.json" ||
		findings[0].FingerprintKey != "header:X-Forwarded-Host" {
		t.Fatalf("later higher-severity reflection was suppressed: %+v", findings[0])
	}
}

func TestWellKnownHostInject_HardcodedURL(t *testing.T) {
	// Server always returns the same hardcoded URL - not vulnerable.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		card := hostInjectCard("https://agent.example.com/")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(card)
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for hardcoded URL, got %d", len(findings))
	}
}

func TestWellKnownHostInject_UnobservedProbeOutcomes(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		reason string
	}{
		{"server error", http.StatusServiceUnavailable, "", "HTTP 503"},
		{"request timeout", http.StatusRequestTimeout, "", "HTTP 408"},
		{"rate limited", http.StatusTooManyRequests, "", "HTTP 429"},
		{"malformed JSON", http.StatusOK, "{", "invalid card JSON"},
		{"non-card JSON", http.StatusOK, `{"status":"ok"}`, "invalid Agent Card"},
		{"partial card", http.StatusOK, `{"name":"Agent"}`, "invalid Agent Card"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/agent-card.json" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if r.Header.Get("X-Original-Host") != "" {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
					return
				}
				_ = json.NewEncoder(w).Encode(hostInjectCard("https://agent.example.com/"))
			}))
			defer srv.Close()

			exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
			findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "X-Original-Host: "+tc.reason) {
				t.Fatalf("want incomplete X-Original-Host probe, got findings=%v err=%v", findings, err)
			}
		})
	}
}

func TestWellKnownHostInject_HeaderRejectionIsObserved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Original-Host") != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(hostInjectCard("https://agent.example.com/"))
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil || len(findings) != 0 {
		t.Fatalf("want clean result for rejected header and absent legacy path, got findings=%v err=%v", findings, err)
	}
}

func TestWellKnownHostInject_PartialFindingKeepsUnobservedProbeIncomplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Original-Host") != "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = "agent.example.com"
		}
		_ = json.NewEncoder(w).Encode(hostInjectCard("https://" + host + "/"))
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) == 0 {
		t.Fatalf("want reflection finding and incomplete probe, got findings=%v err=%v", findings, err)
	}
	if !strings.Contains(err.Error(), "X-Original-Host: HTTP 503") {
		t.Fatalf("outcome omitted unobserved probe: %v", err)
	}
}

func TestWellKnownHostInject_CanonicalVersionFallback(t *testing.T) {
	for _, tc := range []struct {
		name         string
		versionCode  int
		reflect      bool
		wantFindings int
		incomplete   bool
	}{
		{"legacy reflection", http.StatusNotFound, true, 1, false},
		{"legacy hardcoded", http.StatusNotFound, false, 0, false},
		{"failed version, reflection", http.StatusServiceUnavailable, true, 1, true},
		{"failed version, hardcoded", http.StatusServiceUnavailable, false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/agent-card.json" {
					http.NotFound(w, r)
					return
				}
				if r.Header.Get("A2A-Version") == "1.0" {
					w.WriteHeader(tc.versionCode)
					return
				}
				url := "https://agent.example.com/"
				if tc.reflect && r.Header.Get("X-Forwarded-Host") != "" {
					url = "https://" + r.Header.Get("X-Forwarded-Host") + "/"
				}
				_ = json.NewEncoder(w).Encode(hostInjectCard(url))
			}))
			defer srv.Close()

			findings, err := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{
				ID: "a2a-wellknown-hostinject-001",
			}).Execute(t.Context(), srv.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != tc.wantFindings || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("want %d findings, incomplete=%v; got findings=%v err=%v", tc.wantFindings, tc.incomplete, findings, err)
			}
			if tc.incomplete && !strings.Contains(err.Error(), "X-Forwarded-Host: HTTP 503") {
				t.Fatalf("missing failed versioned probe: %v", err)
			}
		})
	}
}

// TestWellKnownHostInject_HostHeaderReflected verifies the forged Host header
// actually reaches the server (req.Host plumbing) and a reflection into the url
// field is reported as a high/RiskIndicator (reflection is proven; the
// attacker-influences-header precondition is not).
func TestWellKnownHostInject_HostHeaderReflected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only trusts the real Host header (not X-Forwarded-*).
		card := hostInjectCard("http://" + r.Host + "/")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(card)
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected a finding when the forged Host header is reflected into url")
	}
	if findings[0].Severity != "high" || findings[0].Confidence != attack.RiskIndicator {
		t.Errorf("expected high/RiskIndicator, got %q/%q", findings[0].Severity, findings[0].Confidence)
	}
}

// TestWellKnownHostInject_NonURLFieldReflected verifies that reflection into a
// non-URL field (description) is downgraded to medium/RiskIndicator.
func TestWellKnownHostInject_NonURLFieldReflected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = "static-host"
		}
		card := hostInjectCard("https://agent.example.com/")
		card["description"] = "Operated from origin " + host
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(card)
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected a finding for non-URL reflection")
	}
	for _, f := range findings {
		if f.Severity != "medium" || f.Confidence != attack.RiskIndicator {
			t.Errorf("expected medium/RiskIndicator for non-URL reflection, got %q/%q (%s)",
				f.Severity, f.Confidence, f.Title)
		}
	}
}

func TestWellKnownHostInject_ReflectsInProviderField(t *testing.T) {
	// Server reflects X-Original-Host into both url and provider.url.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get("X-Original-Host")
		if host == "" {
			host = "static.example.com"
		}
		card := hostInjectCard(fmt.Sprintf("http://%s/api", host))
		card["provider"] = map[string]interface{}{
			"organization": "Acme",
			"url":          fmt.Sprintf("https://%s/company", host),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(card)
	}))
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected findings for server that reflects X-Original-Host")
	}
}

// multiFieldReflectingServer reflects the injected host into TWO url-ish fields and
// serves both well-known paths, which is what makes the ordering matter: the same
// header is probed twice, once per path, and the dedup key is built by joining the
// reflected field names.
func multiFieldReflectingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" && r.URL.Path != "/.well-known/agent.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Host
		}
		w.Header().Set("Content-Type", "application/json")
		card := hostInjectCard("https://" + host + "/a2a")
		card["provider"] = map[string]interface{}{"organization": "Org", "url": "https://" + host + "/org"}
		_ = json.NewEncoder(w).Encode(card)
	}))
}

// Repeated scans must agree and report each header only once.
func TestWellKnownHostInject_ResultIsDeterministic(t *testing.T) {
	srv := multiFieldReflectingServer(t)
	defer srv.Close()

	exec := a2aattack.NewWellKnownHostInjectExecutor(attack.RuleContext{ID: "a2a-wellknown-hostinject-001"})

	var first []string
	for run := 0; run < 12; run++ {
		findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
		if err != nil {
			t.Fatalf("run %d: unexpected error: %v", run, err)
		}

		titles := make([]string, 0, len(findings))
		for _, f := range findings {
			titles = append(titles, f.Title)
		}

		// No header may appear twice: two findings differing only in field order
		// are the same reflection reported once per ordering.
		perHeader := map[string]int{}
		for _, f := range findings {
			for _, h := range []string{"Host", "X-Forwarded-Host", "X-Original-Host", "X-Forwarded-For"} {
				if strings.Contains(f.Title, `"`+h+`"`) {
					perHeader[h]++
				}
			}
		}
		for h, n := range perHeader {
			if n > 1 {
				t.Fatalf("run %d: header %s reported %d times; the same reflection must dedupe across both well-known paths: %v",
					run, h, n, titles)
			}
		}

		if run == 0 {
			first = titles
			continue
		}
		if len(titles) != len(first) {
			t.Fatalf("run %d produced %d finding(s), run 0 produced %d: identical input must give identical output; first=%v now=%v",
				run, len(titles), len(first), first, titles)
		}
		for i := range titles {
			if titles[i] != first[i] {
				t.Fatalf("run %d finding %d differs from run 0: first=%q now=%q", run, i, first[i], titles[i])
			}
		}
	}
}
