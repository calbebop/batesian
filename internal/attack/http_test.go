package attack_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestNewUnauthHTTPClient_StripsToken(t *testing.T) {
	opts := attack.Options{
		Token:          "super-secret",
		TimeoutSeconds: 30,
		SkipTLS:        true,
	}
	vars := attack.NewVars("https://example.com", "")

	c := attack.NewUnauthHTTPClient(opts, vars)

	if attack.TokenOf(c) != "" {
		t.Errorf("NewUnauthHTTPClient: expected empty token, got %q", attack.TokenOf(c))
	}
}

func TestNewHTTPClient_PreservesToken(t *testing.T) {
	opts := attack.Options{
		Token:          "my-token",
		TimeoutSeconds: 10,
	}
	vars := attack.NewVars("https://example.com", "")

	c := attack.NewHTTPClient(opts, vars)

	if attack.TokenOf(c) != "my-token" {
		t.Errorf("NewHTTPClient: expected token %q, got %q", "my-token", attack.TokenOf(c))
	}
}

func TestHTTPClient_ScopesTokenToTargetOrigin(t *testing.T) {
	c := attack.NewHTTPClient(
		attack.Options{Token: "operator-token"},
		attack.NewVars("https://Example.COM/api", ""),
	)

	cases := []struct {
		name string
		url  string
		want bool
	}{
		{"same origin", "https://example.com/metadata", true},
		{"explicit default port", "https://example.com:443/metadata", true},
		{"scheme downgrade", "http://example.com/metadata", false},
		{"different port", "https://example.com:8443/metadata", false},
		{"different host", "https://other.example.com/metadata", false},
		{"invalid destination", "https:///metadata", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.PresentsCredential(tc.url); got != tc.want {
				t.Errorf("PresentsCredential(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}

func TestHTTPClient_UnknownTargetOriginWithholdsToken(t *testing.T) {
	c := attack.NewHTTPClient(attack.Options{Token: "operator-token"}, attack.NewVars("invalid-target", ""))
	if c.PresentsCredential("https://example.com/mcp") {
		t.Fatal("client with no target origin must not send the scan token")
	}
}

func TestHTTPClient_HostOverrideWithholdsAmbientToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host+"|"+r.Header.Get("Authorization"))
	}))
	defer srv.Close()

	targetHost := strings.TrimPrefix(srv.URL, "http://")
	client := attack.NewHTTPClient(attack.Options{Token: "operator-token"}, attack.NewVars(srv.URL, ""))
	for _, tc := range []struct {
		name, method string
		headers      map[string]string
		want         string
	}{
		{"default", http.MethodGet, nil, targetHost + "|Bearer operator-token"},
		{"same Host", http.MethodGet, map[string]string{"Host": targetHost}, targetHost + "|Bearer operator-token"},
		{"different Host", http.MethodGet, map[string]string{"Host": "other.example.test"}, "other.example.test|"},
		{"different Host POST", http.MethodPost, map[string]string{"Host": "other.example.test"}, "other.example.test|"},
		{"explicit Authorization", http.MethodGet,
			map[string]string{"Host": "other.example.test", "Authorization": "Bearer explicit"},
			"other.example.test|Bearer explicit"},
		{"explicit empty Authorization", http.MethodGet,
			map[string]string{"Authorization": ""}, targetHost + "|"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var resp *attack.Response
			var err error
			if tc.method == http.MethodPost {
				resp, err = client.POST(t.Context(), srv.URL, tc.headers, map[string]interface{}{})
			} else {
				resp, err = client.GET(t.Context(), srv.URL, tc.headers)
			}
			if err != nil || resp == nil || resp.BodyString() != tc.want {
				t.Fatalf("response=%v err=%v, want %q", resp, err, tc.want)
			}
		})
	}
}

func TestHTTPClient_RejectsURLCredentialsBeforeSending(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()

	c := attack.NewUnauthHTTPClient(attack.Options{}, attack.NewVars(srv.URL, ""))
	for _, target := range []string{
		strings.Replace(srv.URL, "://", "://user:secret@", 1) + "/mcp",
		srv.URL + "/mcp#fragment",
	} {
		_, err := c.GET(context.Background(), target, nil)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("GET(%q) error = %v", target, err)
		}
	}
	if hits != 0 {
		t.Fatalf("rejected URLs made %d requests", hits)
	}
}

func TestValidateOAuthOrigins(t *testing.T) {
	valid := [][]string{
		{"https://login.example.com"},
		{"https://LOGIN.example.com:443/"},
		{"http://127.0.0.1:8080"},
	}
	for _, origins := range valid {
		if err := attack.ValidateOAuthOrigins(origins); err != nil {
			t.Errorf("ValidateOAuthOrigins(%q) returned %v", origins, err)
		}
	}

	invalid := []string{
		"login.example.com",
		"ftp://login.example.com",
		"https://user@login.example.com",
		"https://login.example.com/oauth",
		"https://login.example.com?tenant=a",
		"https://login.example.com#fragment",
	}
	for _, origin := range invalid {
		if err := attack.ValidateOAuthOrigins([]string{origin}); err == nil {
			t.Errorf("ValidateOAuthOrigins(%q) succeeded", origin)
		}
	}
}

func TestValidateOAuthOriginsErrorsHideCredentials(t *testing.T) {
	const secret = "origin-secret-value"
	for _, raw := range []string{
		"https://user:" + secret + "@login.example.com",
		"https://login.example.com?key=" + secret,
		"https://login.example.com/%zz?key=" + secret,
	} {
		err := attack.ValidateOAuthOrigins([]string{raw})
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("OAuth origin error disclosed credentials: %v", err)
		}
	}
}

func TestValidateOAuthEndpointErrorsHideCredentials(t *testing.T) {
	const secret = "private-canary"
	c := attack.NewHTTPClient(attack.Options{}, attack.NewVars("https://api.example.com/mcp", ""))
	for _, raw := range []string{
		"https://other.example.com/" + secret + "?code=" + secret,
		"https://user:" + secret + "@api.example.com/register",
		"https://api.example.com/register#" + secret,
		"https://api.example.com/%zz?code=" + secret,
		secret + "://example.com/register",
	} {
		err := c.ValidateOAuthEndpoint(raw)
		if !errors.Is(err, attack.ErrInconclusive) || strings.Contains(err.Error(), secret) {
			t.Fatalf("OAuth endpoint error disclosed credentials for %q: %v", raw, err)
		}
	}
	err := c.ValidateOAuthEndpoint("https://other.example.com/register")
	if err == nil || !strings.Contains(err.Error(), "authorize https://other.example.com:443 explicitly with --oauth-origin") {
		t.Fatalf("authorized-origin guidance missing: %v", err)
	}
}

func TestHTTPClient_OAuthDestinationPolicy(t *testing.T) {
	c := attack.NewHTTPClient(attack.Options{
		OAuthOrigins: []string{"https://login.example.com"},
	}, attack.NewVars("https://api.example.com/mcp", ""))

	cases := []struct {
		name    string
		url     string
		allowed bool
	}{
		{"target origin", "https://api.example.com/register", true},
		{"target default port", "https://api.example.com:443/register", true},
		{"authorized external origin", "https://LOGIN.example.com:443/register", true},
		{"different host", "https://other.example.com/register", false},
		{"scheme downgrade", "http://api.example.com/register", false},
		{"different port", "https://api.example.com:8443/register", false},
		{"relative URL", "/register", false},
		{"userinfo", "https://user@api.example.com/register", false},
		{"fragment", "https://api.example.com/register#token", false},
		{"non HTTP scheme", "file:///etc/passwd", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := c.ValidateOAuthEndpoint(tc.url)
			if tc.allowed && err != nil {
				t.Fatalf("expected %q to be allowed: %v", tc.url, err)
			}
			if !tc.allowed && !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("expected %q to be rejected as inconclusive, got %v", tc.url, err)
			}
		})
	}
}

func TestHTTPClient_GETOAuthDoesNotContactUnapprovedOrigin(t *testing.T) {
	hits := 0
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	c := attack.NewHTTPClient(attack.Options{}, attack.NewVars("http://target.example", ""))
	_, err := c.GETOAuth(context.Background(), collector.URL+"/metadata", nil)
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
	if hits != 0 {
		t.Fatalf("unapproved origin received %d requests", hits)
	}
}

// TestUserAgent_IncludesVersion verifies the User-Agent header reflects
// attack.Version so support / supportability of bug reports stays accurate.
func TestUserAgent_IncludesVersion(t *testing.T) {
	prev := attack.Version
	attack.Version = "0.99.0-test"
	t.Cleanup(func() { attack.Version = prev })

	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := attack.NewHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	if _, err := c.GET(context.Background(), srv.URL, nil); err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	if !strings.Contains(seen, "batesian/0.99.0-test") {
		t.Errorf("expected User-Agent to contain batesian/0.99.0-test, got %q", seen)
	}
}

// TestResponseContainsAny_SkipsEmptySubstring guards against the empty-needle
// false positive: strings.Contains(body, "") is always true, so an optional,
// absent value (e.g. a missing contextId) must not match any body.
func TestResponseContainsAny_SkipsEmptySubstring(t *testing.T) {
	r := &attack.Response{Body: []byte(`{"jsonrpc":"2.0","result":null}`)}

	if r.ContainsAny("") {
		t.Error(`ContainsAny("") matched; empty needle must be skipped`)
	}
	if r.ContainsAny("", "absent") {
		t.Error(`ContainsAny("", "absent") matched; neither needle is present`)
	}
	if !r.ContainsAny("", "result") {
		t.Error(`ContainsAny("", "result") did not match a present non-empty needle`)
	}
}

// TestResponse_IsAccepted distinguishes JSON-RPC results from generic 2xx bodies.
func TestResponse_IsAccepted(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
		want bool
	}{
		{"valid result object", 200, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`, true},
		{"large result number", 200, `{"jsonrpc":"2.0","id":1,"result":{"value":1e400}}`, true},
		{"null result is a valid success", 200, `{"jsonrpc":"2.0","id":1,"result":null}`, true},
		{"empty-object result is a valid success", 200, `{"jsonrpc":"2.0","id":1,"result":{}}`, true},
		{"versionless result is not JSON-RPC", 200, `{"id":1,"result":{}}`, false},
		{"result without id is not JSON-RPC", 200, `{"jsonrpc":"2.0","result":{}}`, false},
		{"wrong version is not JSON-RPC", 200, `{"jsonrpc":"1.0","id":1,"result":{}}`, false},
		{"error envelope is rejection", 200, `{"jsonrpc":"2.0","error":{"code":-32600}}`, false},
		{"html body is rejection", 200, `<html><body>please log in</body></html>`, false},
		{"empty body is rejection", 200, ``, false},
		{"bare object with no result is rejection", 200, `{"jsonrpc":"2.0"}`, false},
		{"non-2xx is rejection", 401, `{"result":{}}`, false},
		{"both result and error is rejection", 200, `{"result":{},"error":{"code":-1}}`, false},
		{"trailing JSON is rejection", 200, `{"result":{}}{"result":{}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &attack.Response{StatusCode: tc.code, Body: []byte(tc.body)}
			if got := r.IsAccepted(); got != tc.want {
				t.Errorf("IsAccepted() = %v, want %v (body=%q)", got, tc.want, tc.body)
			}
		})
	}
}

// TestResponse_IsJSON guards the raw-HTTP body gate used where a response is a
// bare JSON object (not a JSON-RPC result envelope), e.g. an A2A extended card
// fetched over HTTP GET.
func TestResponse_IsJSON(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"object", `{"name":"agent","url":"https://x"}`, true},
		{"object with large number", `{"name":"agent","capacity":1e400}`, true},
		{"empty object", `{}`, true},
		{"html", `<html>`, false},
		{"empty", ``, false},
		{"array is not an object", `[1,2,3]`, false},
		{"null is not an object", `null`, false},
		{"bare scalar", `"hello"`, false},
		{"trailing JSON", `{} {}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &attack.Response{StatusCode: 200, Body: []byte(tc.body)}
			if got := r.IsJSON(); got != tc.want {
				t.Errorf("IsJSON() = %v, want %v (body=%q)", got, tc.want, tc.body)
			}
		})
	}
}

func TestResponse_JSONFieldLargeNumber(t *testing.T) {
	r := &attack.Response{Body: []byte(`{"registration_endpoint":"https://example.test/register","size":1e400,"nested":{"count":9007199254740993}}`)}
	if got := r.JSONField("registration_endpoint"); got != "https://example.test/register" {
		t.Errorf("registration endpoint = %q", got)
	}
	if got := r.JSONField("nested.count"); got != "9007199254740993" {
		t.Errorf("nested count = %q, want exact integer", got)
	}
}

// TestHTTPClient_DoesNotFollowRedirects guards S1: the scan client must return
// the 3xx itself rather than follow it. Following would both mask an auth
// rejection (302 -> 200 login page read as success) and risk bouncing a request
// carrying the operator's bearer token to a third-party host.
func TestHTTPClient_DoesNotFollowRedirects(t *testing.T) {
	loginHit := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound) // 302
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		select {
		case loginHit <- struct{}{}:
		default:
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>login</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := attack.NewHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	resp, err := c.GET(context.Background(), srv.URL+"/start", nil)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 (redirect not followed), got %d", resp.StatusCode)
	}
	select {
	case <-loginHit:
		t.Fatal("client followed the redirect to /login; it must return the 3xx")
	default:
	}
}

// TestHTTPClient_RedirectDoesNotForwardToken guards the security property behind
// S1: because the client does not follow redirects, a request carrying the
// operator's bearer token is never forwarded to the redirect target (which may
// be a third-party host). A redirecting endpoint must not become a token leak.
func TestHTTPClient_RedirectDoesNotForwardToken(t *testing.T) {
	gotAuthz := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/sink", http.StatusFound) // 302
	})
	mux.HandleFunc("/sink", func(w http.ResponseWriter, r *http.Request) {
		select {
		case gotAuthz <- r.Header.Get("Authorization"):
		default:
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := attack.NewHTTPClient(attack.Options{TimeoutSeconds: 5, Token: "operator-bearer-secret"}, attack.NewVars(srv.URL, ""))
	resp, err := c.GET(context.Background(), srv.URL+"/start", nil)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 (redirect not followed), got %d", resp.StatusCode)
	}
	select {
	case authz := <-gotAuthz:
		t.Fatalf("bearer token was forwarded to the redirect target (Authorization=%q); the client must not follow redirects", authz)
	default:
		// good: /sink was never reached, so the token stayed put
	}
}

// A body that fits must arrive whole. The previous 1 MB cap truncated silently,
// and a truncated JSON-RPC result is unparseable, which rules that treat an
// unparseable probe the same as a refused one reported as a clean surface. A
// wide-open MCP server was measured producing 1 finding with 1.33 MB responses
// and 7 with 20 KB ones, with nothing else changed.
func TestHTTPClient_LargeBodyIsNotTruncated(t *testing.T) {
	// Comfortably past the old 1 MB limit, comfortably under the new one.
	payload := `{"jsonrpc":"2.0","id":1,"result":{"pad":"` + strings.Repeat("x", 4<<20) + `"}}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, payload)
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 30}, attack.NewVars(srv.URL, ""))
	resp, err := client.POST(context.Background(), srv.URL, nil, map[string]interface{}{"jsonrpc": "2.0"})
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	if len(resp.Body) != len(payload) {
		t.Fatalf("body is %d bytes, want %d: a fitting body must not be shortened", len(resp.Body), len(payload))
	}
	// The point of not truncating: the result still parses, so the rule sees a
	// success rather than what looks like a malformed reply.
	if !resp.IsAccepted() {
		t.Error("a large but valid JSON-RPC result must read as accepted")
	}
}

func TestHTTPClientGETLimitedDoesNotChangeOtherRequests(t *testing.T) {
	payload := strings.Repeat("x", 128)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer srv.Close()
	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	if _, err := client.GETLimited(t.Context(), srv.URL, nil, 64); err == nil ||
		!strings.Contains(err.Error(), "read limit") {
		t.Fatalf("bounded GET error = %v, want read-limit error", err)
	}
	resp, err := client.GET(t.Context(), srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != len(payload) {
		t.Fatalf("later GET body length = %d, want %d", len(resp.Body), len(payload))
	}
}

// Over the limit is an explicit error, not a quietly shortened body. Returning a
// truncated body would be indistinguishable from a server sending malformed JSON.
func TestHTTPClient_OverLimitBodyIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// 33 MB of payload, past the 32 MB ceiling.
		_, _ = io.WriteString(w, `{"result":"`+strings.Repeat("x", 33<<20)+`"}`)
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 60}, attack.NewVars(srv.URL, ""))
	resp, err := client.POST(context.Background(), srv.URL, nil, map[string]interface{}{"jsonrpc": "2.0"})
	if err == nil {
		t.Fatalf("expected an error for an over-limit body, got a %d byte response", len(resp.Body))
	}
	if !strings.Contains(err.Error(), "read limit") {
		t.Errorf("error should name the read limit, got: %v", err)
	}
}

// The scan client must route through the configured proxy. Every transport here
// used to be a bare &http.Transport{}, which ignores even HTTPS_PROXY, while the
// OAuth clients left Transport nil and so honoured it. An operator who set
// HTTPS_PROXY captured the OAuth traffic and nothing else, and a capture that
// looks complete but is not is worse than no proxy support.
func TestTransport_RoutesThroughProxy(t *testing.T) {
	var proxied []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = append(proxied, r.Host)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer proxy.Close()

	client := attack.NewUnauthHTTPClient(
		attack.Options{TimeoutSeconds: 5, Proxy: strings.TrimPrefix(proxy.URL, "http://")},
		attack.NewVars("http://target.invalid", ""))

	// target.invalid does not resolve, so a response can only have come via the proxy.
	resp, err := client.POST(context.Background(), "http://target.invalid/mcp", nil,
		map[string]interface{}{"jsonrpc": "2.0"})
	if err != nil {
		t.Fatalf("request should have gone through the proxy: %v", err)
	}
	if !resp.IsAccepted() {
		t.Errorf("expected the proxy's response, got HTTP %d %s", resp.StatusCode, resp.BodyString())
	}
	if len(proxied) != 1 || proxied[0] != "target.invalid" {
		t.Errorf("proxy should have seen one request for target.invalid, saw %v", proxied)
	}
}

// A mistyped proxy must fail loudly. Falling back to a direct connection would let
// the operator believe they were intercepting when they were not.
func TestTransport_UnusableProxyFailsRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"result":{}}`)
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(
		attack.Options{TimeoutSeconds: 5, Proxy: "ftp://nope:21"},
		attack.NewVars(srv.URL, ""))

	if _, err := client.POST(context.Background(), srv.URL, nil, map[string]interface{}{}); err == nil {
		t.Error("an unusable proxy must fail the request, not silently connect directly")
	}
}
