package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

type resourceMetadataFixture struct {
	challenge    string
	metadata     map[string]metadataResponse
	public       bool
	custom       bool
	metadataAuth string
}

type metadataResponse struct {
	status      int
	contentType string
	body        string
}

func newResourceMetadataServer(t *testing.T, fixture *resourceMetadataFixture) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fixture.metadataAuth = r.Header.Get("Authorization")
			response, ok := fixture.metadata[r.URL.RequestURI()]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if response.contentType == "" {
				response.contentType = "application/json"
			}
			w.Header().Set("Content-Type", response.contentType)
			if response.status != 0 {
				w.WriteHeader(response.status)
			}
			_, _ = w.Write([]byte(response.body))
			return
		}
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		var call struct {
			Method string `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&call) != nil || call.Method != "initialize" {
			http.NotFound(w, r)
			return
		}
		if !fixture.public && r.Header.Get("Authorization") != "Bearer good" {
			if fixture.custom {
				w.Header().Set("WWW-Authenticate", "Basic realm=private")
			} else {
				w.Header().Set("WWW-Authenticate", fixture.challenge)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`))
	}))
}

func resourceMetadataExecutor() *mcpattack.OAuthResourceMetadataExecutor {
	return mcpattack.NewOAuthResourceMetadataExecutor(attack.RuleContext{
		ID: "mcp-oauth-resource-metadata-001", Name: "MCP OAuth Protected Resource Metadata", Remediation: "Publish valid metadata.",
	})
}

func runResourceMetadata(t *testing.T, endpoint string) ([]attack.Finding, error) {
	t.Helper()
	opts := testOpts()
	opts.Token = "good"
	return resourceMetadataExecutor().Execute(context.Background(), endpoint, opts)
}

func metadataDocument(resource, issuer string) string {
	return fmt.Sprintf(`{"resource":%q,"authorization_servers":[%q]}`, resource, issuer)
}

func TestOAuthResourceMetadata_WellKnownLocations(t *testing.T) {
	for _, tc := range []struct {
		name        string
		path        string
		resource    string
		otherPath   string
		otherBody   string
		wantFinding bool
	}{
		{name: "path specific", path: "/.well-known/oauth-protected-resource/mcp", resource: "endpoint"},
		{name: "root fallback", path: "/.well-known/oauth-protected-resource", resource: "origin"},
		{name: "invalid path and valid root", path: "/.well-known/oauth-protected-resource", resource: "origin", otherPath: "/.well-known/oauth-protected-resource/mcp", otherBody: `{"resource":"wrong","authorization_servers":[]}`},
		{name: "wrong path resource", path: "/.well-known/oauth-protected-resource/mcp", resource: "origin", wantFinding: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &resourceMetadataFixture{challenge: "Bearer", metadata: make(map[string]metadataResponse)}
			srv := newResourceMetadataServer(t, fixture)
			defer srv.Close()
			resource := srv.URL + "/mcp"
			if tc.resource == "origin" {
				resource = srv.URL
			}
			fixture.metadata[tc.path] = metadataResponse{body: metadataDocument(resource, srv.URL)}
			if tc.otherPath != "" {
				fixture.metadata[tc.otherPath] = metadataResponse{body: tc.otherBody}
			}
			findings, err := runResourceMetadata(t, srv.URL+"/mcp")
			if err != nil || (len(findings) == 1) != tc.wantFinding {
				t.Fatalf("findings=%v, err=%v", findings, err)
			}
		})
	}
}

func TestOAuthResourceMetadata_AdvertisedURLTakesPriority(t *testing.T) {
	for _, valid := range []bool{true, false} {
		t.Run(fmt.Sprint(valid), func(t *testing.T) {
			fixture := &resourceMetadataFixture{metadata: make(map[string]metadataResponse)}
			srv := newResourceMetadataServer(t, fixture)
			defer srv.Close()
			fixture.challenge = `Bearer resource_metadata="` + srv.URL + `/private-metadata?key=secret"`
			resource := srv.URL + "/mcp"
			if !valid {
				resource = srv.URL
			}
			fixture.metadata["/private-metadata?key=secret"] = metadataResponse{body: metadataDocument(resource, srv.URL)}
			fixture.metadata["/.well-known/oauth-protected-resource/mcp"] = metadataResponse{body: metadataDocument(srv.URL+"/mcp", srv.URL)}
			findings, err := runResourceMetadata(t, srv.URL+"/mcp")
			if err != nil || (len(findings) == 0) != valid {
				t.Fatalf("findings=%v, err=%v", findings, err)
			}
			if !valid && strings.Contains(findings[0].Evidence, "secret") {
				t.Fatalf("finding exposed metadata URL query: %s", findings[0].Evidence)
			}
			if fixture.metadataAuth != "" {
				t.Fatalf("metadata request carried scan credential: %q", fixture.metadataAuth)
			}
		})
	}
}

func TestOAuthResourceMetadata_IgnoresOtherChallengeMetadata(t *testing.T) {
	fixture := &resourceMetadataFixture{metadata: make(map[string]metadataResponse)}
	srv := newResourceMetadataServer(t, fixture)
	defer srv.Close()
	fixture.challenge = `Basic resource_metadata="` + srv.URL + `/bad", Bearer`
	fixture.metadata["/bad"] = metadataResponse{body: `{"resource":"wrong"}`}
	fixture.metadata["/.well-known/oauth-protected-resource/mcp"] = metadataResponse{
		body: metadataDocument(srv.URL+"/mcp", srv.URL),
	}
	findings, err := runResourceMetadata(t, srv.URL+"/mcp")
	if err != nil || len(findings) != 0 {
		t.Fatalf("non-Bearer metadata pointer should not override well-known discovery: findings=%v, err=%v", findings, err)
	}
}

func TestOAuthResourceMetadata_InvalidDocuments(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response metadataResponse
	}{
		{name: "missing issuers", response: metadataResponse{body: `{"resource":"PLACEHOLDER"}`}},
		{name: "empty issuers", response: metadataResponse{body: `{"resource":"PLACEHOLDER","authorization_servers":[]}`}},
		{name: "wrong issuer type", response: metadataResponse{body: `{"resource":"PLACEHOLDER","authorization_servers":"https://issuer.example"}`}},
		{name: "wrong content type", response: metadataResponse{contentType: "text/html", body: `{"resource":"PLACEHOLDER","authorization_servers":["https://issuer.example"]}`}},
		{name: "private metadata", response: metadataResponse{status: http.StatusUnauthorized}},
		{name: "malformed object", response: metadataResponse{body: `{"resource":`}},
		{name: "invalid issuer URL", response: metadataResponse{body: `{"resource":"PLACEHOLDER","authorization_servers":["ftp://issuer.example"]}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &resourceMetadataFixture{challenge: "Bearer", metadata: make(map[string]metadataResponse)}
			srv := newResourceMetadataServer(t, fixture)
			defer srv.Close()
			response := tc.response
			response.body = strings.ReplaceAll(response.body, "PLACEHOLDER", srv.URL+"/mcp")
			fixture.metadata["/.well-known/oauth-protected-resource/mcp"] = response
			findings, err := runResourceMetadata(t, srv.URL+"/mcp")
			if err != nil || len(findings) != 1 || findings[0].Confidence != attack.RiskIndicator {
				t.Fatalf("findings=%v, err=%v", findings, err)
			}
		})
	}
}

func TestOAuthResourceMetadata_IssuerURLs(t *testing.T) {
	for _, tc := range []struct {
		name        string
		issuers     []string
		wantFinding bool
	}{
		{name: "loopback HTTP", issuers: []string{"LOOPBACK"}},
		{name: "HTTPS", issuers: []string{"https://issuer.example/tenant"}},
		{name: "uppercase HTTPS", issuers: []string{"HTTPS://issuer.example"}},
		{name: "IPv6 loopback HTTP", issuers: []string{"http://[::1]:4321"}},
		{name: "qualified localhost HTTP", issuers: []string{"http://localhost.:4321"}},
		{name: "two HTTPS issuers", issuers: []string{"https://one.example", "https://two.example"}},
		{name: "remote HTTP", issuers: []string{"http://issuer.example"}, wantFinding: true},
		{name: "localhost lookalike", issuers: []string{"http://localhost.evil"}, wantFinding: true},
		{name: "issuer query", issuers: []string{"https://issuer.example/tenant?region=one"}, wantFinding: true},
		{name: "empty issuer query", issuers: []string{"https://issuer.example/tenant?"}, wantFinding: true},
		{name: "empty issuer fragment", issuers: []string{"https://issuer.example/tenant#"}, wantFinding: true},
		{name: "invalid issuer port", issuers: []string{"https://issuer.example:bad"}, wantFinding: true},
		{name: "invalid second issuer", issuers: []string{"https://one.example", "http://two.example"}, wantFinding: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &resourceMetadataFixture{challenge: "Bearer", metadata: make(map[string]metadataResponse)}
			srv := newResourceMetadataServer(t, fixture)
			defer srv.Close()
			issuers := append([]string(nil), tc.issuers...)
			for i, issuer := range issuers {
				if issuer == "LOOPBACK" {
					issuers[i] = srv.URL
				}
			}
			body, err := json.Marshal(map[string]any{
				"resource": srv.URL + "/mcp", "authorization_servers": issuers,
			})
			if err != nil {
				t.Fatal(err)
			}
			fixture.metadata["/.well-known/oauth-protected-resource/mcp"] = metadataResponse{body: string(body)}
			findings, err := runResourceMetadata(t, srv.URL+"/mcp")
			if err != nil || (len(findings) == 1) != tc.wantFinding {
				t.Fatalf("findings=%v, err=%v", findings, err)
			}
		})
	}
}

func TestOAuthResourceMetadata_MissingAndAmbiguous(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fixture     resourceMetadataFixture
		wantFinding bool
		wantUnknown bool
	}{
		{name: "both missing", fixture: resourceMetadataFixture{challenge: "Bearer"}, wantFinding: true},
		{name: "unavailable", fixture: resourceMetadataFixture{challenge: "Bearer", metadata: map[string]metadataResponse{"/.well-known/oauth-protected-resource/mcp": {status: http.StatusServiceUnavailable}}}, wantUnknown: true},
		{name: "custom auth", fixture: resourceMetadataFixture{custom: true}, wantUnknown: true},
		{name: "public MCP", fixture: resourceMetadataFixture{public: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := tc.fixture
			srv := newResourceMetadataServer(t, &fixture)
			defer srv.Close()
			findings, err := runResourceMetadata(t, srv.URL+"/mcp")
			if (len(findings) == 1) != tc.wantFinding || errors.Is(err, attack.ErrInconclusive) != tc.wantUnknown {
				t.Fatalf("findings=%v, err=%v", findings, err)
			}
		})
	}
}

func TestOAuthResourceMetadata_NoMCPProof(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	findings, err := runResourceMetadata(t, srv.URL+"/mcp")
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("generic OAuth challenge should be inconclusive: findings=%v, err=%v", findings, err)
	}
}

func TestOAuthResourceMetadata_OffOriginChallenge(t *testing.T) {
	var outsideRequests int
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideRequests++
		w.WriteHeader(http.StatusOK)
	}))
	defer outside.Close()
	fixture := &resourceMetadataFixture{challenge: `Bearer resource_metadata="` + outside.URL + `/metadata"`}
	srv := newResourceMetadataServer(t, fixture)
	defer srv.Close()
	findings, err := runResourceMetadata(t, srv.URL+"/mcp")
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || outsideRequests != 0 {
		t.Fatalf("off-origin metadata must not be fetched: findings=%v, err=%v, requests=%d", findings, err, outsideRequests)
	}
}

func TestOAuthResourceMetadata_QueryBoundResource(t *testing.T) {
	fixture := &resourceMetadataFixture{challenge: "Bearer", metadata: make(map[string]metadataResponse)}
	srv := newResourceMetadataServer(t, fixture)
	defer srv.Close()
	fixture.metadata["/.well-known/oauth-protected-resource/mcp?tenant=one"] = metadataResponse{
		body: metadataDocument(srv.URL+"/mcp?tenant=one", srv.URL),
	}
	findings, err := runResourceMetadata(t, srv.URL+"/mcp?tenant=one")
	if err != nil || len(findings) != 0 {
		t.Fatalf("query-bound resource: findings=%v, err=%v", findings, err)
	}
}

func TestOAuthResourceMetadata_ModernGate(t *testing.T) {
	for _, openDiscovery := range []bool{true, false} {
		srv := modernAuthServerWithDiscovery(t, func(auth string) bool { return auth == "Bearer good" }, openDiscovery)
		findings, err := runResourceMetadata(t, srv.URL+"/mcp")
		srv.Close()
		if err != nil || len(findings) != 1 {
			t.Fatalf("open discovery=%v: findings=%v, err=%v", openDiscovery, findings, err)
		}
	}
}
