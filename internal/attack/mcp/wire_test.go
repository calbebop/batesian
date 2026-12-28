package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

// These pin the transport contract each era imposes, taken from probing the
// official Python SDK. Getting any of them wrong is silent: the request is
// answered by the wrong handler, or rejected in a way a rule reads as "secure".

type captured struct {
	method   string
	headers  http.Header
	params   map[string]interface{}
	protoHdr string
	methHdr  string
}

func TestEventsRequestsMirrorName(t *testing.T) {
	session := mcpSession{Era: EraModern}
	for _, method := range []string{"events/poll", "events/stream", "events/subscribe", "events/unsubscribe"} {
		headers, _ := session.request(1, method, map[string]interface{}{"name": "sample.event"})
		if got := headers["Mcp-Name"]; got != "sample.event" {
			t.Errorf("%s Mcp-Name = %q", method, got)
		}
	}
	headers, _ := session.request(1, "events/list", nil)
	if got := headers["Mcp-Name"]; got != "" {
		t.Errorf("events/list should not carry Mcp-Name, got %q", got)
	}
}

// wireServer records what it receives and answers as the requested eras allow.
// serveLegacy and serveModern decide which wires exist, so a dual-era server, a
// legacy-only one and a modern-only one are all expressible.
func wireServer(t *testing.T, serveLegacy, serveModern bool) (*httptest.Server, *[]captured) {
	t.Helper()

	var seen []captured
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		method, _ := body["method"].(string)
		params, _ := body["params"].(map[string]interface{})
		seen = append(seen, captured{
			method:   method,
			headers:  r.Header.Clone(),
			params:   params,
			protoHdr: r.Header.Get("MCP-Protocol-Version"),
			methHdr:  r.Header.Get("Mcp-Method"),
		})

		w.Header().Set("Content-Type", "application/json")
		modern := r.Header.Get("MCP-Protocol-Version") == modernEraVersion

		// A modern server enforces the header mirror and the _meta block, exactly
		// as the SDK does, so a malformed probe fails here rather than passing
		// quietly.
		if modern {
			if !serveModern {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": body["id"],
					"error": map[string]interface{}{"code": -32022, "message": "UnsupportedProtocolVersion"},
				})
				return
			}
			if r.Header.Get("Mcp-Method") != method {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": body["id"],
					"error": map[string]interface{}{"code": -32020, "message": "HeaderMismatch"},
				})
				return
			}
			// The SDK also requires Mcp-Name to mirror the named subject, for the
			// three methods that address one.
			if key, bearing := nameBearingMethods[method]; bearing {
				if want, ok := params[key].(string); ok && want != "" && r.Header.Get("Mcp-Name") != want {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": body["id"],
						"error": map[string]interface{}{"code": -32020, "message": "mcp-name header does not match"},
					})
					return
				}
			}
			if _, ok := params["_meta"].(map[string]interface{}); !ok {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": body["id"],
					"error": map[string]interface{}{"code": -32602, "message": "params._meta is required"},
				})
				return
			}
			result := map[string]interface{}{
				"cacheScope": "private", "resultType": "complete", "ttlMs": 0,
				"_meta": map[string]interface{}{},
			}
			switch method {
			case "server/discover":
				result["supportedVersions"] = []string{modernEraVersion}
				result["capabilities"] = map[string]interface{}{
					"tools": map[string]interface{}{}, "resources": map[string]interface{}{},
				}
			case "tools/list":
				result["tools"] = []interface{}{map[string]interface{}{"name": "echo"}}
			case "resources/read":
				result["contents"] = []interface{}{
					map[string]interface{}{"uri": params["uri"], "text": "content"},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body["id"], "result": result,
			})
			return
		}

		if !serveLegacy {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body["id"],
				"error": map[string]interface{}{"code": -32000, "message": "Bad Request"},
			})
			return
		}
		switch method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body["id"],
				"result": map[string]interface{}{
					"protocolVersion": "2025-06-18",
					"serverInfo":      map[string]interface{}{"name": "wire", "version": "1"},
					"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body["id"],
				"result": map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "echo"}}},
			})
		}
	}))
	return srv, &seen
}

func wireClient() *attack.HTTPClient {
	return attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars("", ""))
}

// A dual-era server must yield both wires. A rule that walked only the first
// would report on one era while the other went untested.
func TestOpenSessions_DualEraYieldsBothWires(t *testing.T) {
	srv, _ := wireServer(t, true, true)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions (legacy + modern), got %d", len(sessions))
	}
	if sessions[0].Era != EraLegacy || sessions[1].Era != EraModern {
		t.Errorf("expected legacy then modern, got %v then %v", sessions[0].Era, sessions[1].Era)
	}
	if sessions[0].SessionID == "" {
		t.Error("legacy session carries no session id")
	}
	if sessions[1].SessionID != "" {
		t.Error("modern session must carry no session id: the era has none")
	}
}

func TestOpenSessions_LegacyOnly(t *testing.T) {
	srv, _ := wireServer(t, true, false)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sessions) != 1 || sessions[0].Era != EraLegacy {
		t.Fatalf("expected one legacy session, got %d: %+v", len(sessions), sessions)
	}
}

// A modern-only server is the case the legacy handshake cannot reach at all, and
// the one era detection was built for.
func TestOpenSessions_ModernOnly(t *testing.T) {
	srv, _ := wireServer(t, false, true)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sessions) != 1 || sessions[0].Era != EraModern {
		t.Fatalf("expected one modern session, got %d: %+v", len(sessions), sessions)
	}
	if !sessions[0].ServerSupports("tools") {
		t.Error("capabilities from server/discover should read through ServerSupports unchanged")
	}
}

func TestOpenSessions_ModernAtSeparatePath(t *testing.T) {
	var apiProbes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		modern := r.Header.Get("MCP-Protocol-Version") == modernEraVersion
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/mcp" && !modern && req["method"] == "initialize":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]interface{}{
					"protocolVersion": "2025-06-18", "serverInfo": map[string]string{"name": "split", "version": "1"},
					"capabilities": map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
		case r.URL.Path == "/mcp" && !modern && req["method"] == "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/api" && modern && req["method"] == "server/discover":
			apiProbes.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]interface{}{
					"supportedVersions": []string{modernEraVersion},
					"capabilities":      map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil || len(sessions) != 2 || sessions[0].Endpoint != srv.URL+"/mcp" || sessions[1].Endpoint != srv.URL+"/api" {
		t.Fatalf("origin sessions=%+v err=%v; want legacy /mcp and modern /api", sessions, err)
	}
	if apiProbes.Load() != 1 {
		t.Fatalf("modern /api probes=%d, want 1", apiProbes.Load())
	}
	findings, err := NewEraDowngradeExecutor(attack.RuleContext{ID: "mcp-era-downgrade-001"}).
		Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("different endpoints must not prove an era downgrade: findings=%+v err=%v", findings, err)
	}

	sessions, err = openSessions(context.Background(), wireClient(), srv.URL+"/mcp")
	if err != nil || len(sessions) != 1 || sessions[0].Era != EraLegacy {
		t.Fatalf("explicit endpoint sessions=%+v err=%v; want only legacy /mcp", sessions, err)
	}
	if apiProbes.Load() != 2 {
		t.Fatalf("explicit endpoint crossed into /api: %d probes", apiProbes.Load())
	}
}

func TestDiscoverModern_CorrelatesResponse(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		status     int
		wantModern bool
		incomplete bool
	}{
		{"matching result", `{"jsonrpc":"2.0","id":"batesian-discover","result":{"supportedVersions":["2026-07-28"],"capabilities":{}}}`, 0, true, false},
		{"legacy version", `{"jsonrpc":"2.0","id":"batesian-discover","result":{"supportedVersions":["2025-06-18"]}}`, 0, false, false},
		{"method absent", `{"jsonrpc":"2.0","id":"batesian-discover","error":{"code":-32601,"message":"Method not found"}}`, 0, false, false},
		{"auth error", `{"jsonrpc":"2.0","id":"batesian-discover","error":{"code":-32001,"message":"Unauthorized"}}`, 0, false, true},
		{"accepted without body", ``, http.StatusAccepted, false, false},
		{"stale result", `{"jsonrpc":"2.0","id":"stale","result":{"supportedVersions":["2026-07-28"]}}`, 0, false, true},
		{"stale result without versions", `{"jsonrpc":"2.0","id":"stale","result":{}}`, 0, false, true},
		{"stale method error", `{"jsonrpc":"2.0","id":"stale","error":{"code":-32601,"message":"Method not found"}}`, 0, false, true},
		{"numeric id", `{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"]}}`, 0, false, true},
		{"missing jsonrpc", `{"id":"batesian-discover","result":{"supportedVersions":["2026-07-28"]}}`, 0, false, true},
		{"missing versions", `{"jsonrpc":"2.0","id":"batesian-discover","result":{}}`, 0, false, false},
		{"trailing response", `{"jsonrpc":"2.0","id":"batesian-discover","result":{"supportedVersions":["2026-07-28"]}} {}`, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, ok, err := discoverModern(context.Background(), wireClient(), srv.URL)
			if ok != tc.wantModern || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("modern=%t err=%v, want modern=%t incomplete=%t", ok, err, tc.wantModern, tc.incomplete)
			}
		})
	}
}

func TestOpenSessions_AnonymousRejectionDoesNotHideAuthenticatedModernWire(t *testing.T) {
	var modernProbes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("MCP-Protocol-Version") == modernEraVersion {
			modernProbes.Add(1)
			if r.Header.Get("Authorization") != "Bearer test-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]interface{}{
					"resultType": "complete", "supportedVersions": []string{modernEraVersion},
					"capabilities": map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
			return
		}
		switch req["method"] {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]interface{}{
					"protocolVersion": "2025-06-18", "serverInfo": map[string]interface{}{"name": "dual", "version": "1"},
					"capabilities": map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	opts := attack.Options{TimeoutSeconds: 5, Token: "test-token", Discovery: attack.NewDiscoveryCache()}
	vars := attack.NewVars(srv.URL, "")
	anonymous := attack.NewUnauthHTTPClient(opts, vars)
	sessions, err := openSessions(context.Background(), anonymous, srv.URL)
	if !errors.Is(err, attack.ErrInconclusive) || len(sessions) != 1 || sessions[0].Era != EraLegacy {
		t.Fatalf("anonymous sessions = %+v, err = %v; want legacy and incomplete modern discovery", sessions, err)
	}

	authenticated := attack.NewHTTPClient(opts, vars)
	sessions, err = openSessions(context.Background(), authenticated, srv.URL)
	if err != nil || len(sessions) != 2 || sessions[1].Era != EraModern {
		t.Fatalf("authenticated sessions = %+v, err = %v; want both wires", sessions, err)
	}
	if got := modernProbes.Load(); got != 2 {
		t.Fatalf("modern discovery requests = %d, want one per credential context", got)
	}
}

// discoveryOnlyServer serves the handshake wire, answers server/discover on any
// version while naming only handshake-era versions, and rejects every modern
// request with the plain-text 400 the Go SDK returns. Nothing is gated.
//
// This is the shape that made the modern wire look present when it is not: a
// server built on the Go SDK without StreamableHTTPOptions.Stateless. Every
// server must implement the discovery RPC, so answering it says nothing about
// which wire is served.
func discoveryOnlyServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		method, _ := body["method"].(string)
		id := body["id"]

		if method == "server/discover" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"resultType":        "complete",
					"supportedVersions": []string{"2025-11-25", "2025-06-18", "2024-11-05"},
					"capabilities":      map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
			return
		}
		if r.Header.Get("MCP-Protocol-Version") == modernEraVersion {
			// Not a JSON-RPC error and not an authorization refusal: the version
			// is simply not served here.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`Bad Request: protocol version "2026-07-28" is only supported on stateless HTTP servers`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"protocolVersion": "2025-06-18",
					"serverInfo":      map[string]interface{}{"name": "discovery-only", "version": "1"},
					"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "echo"}}},
			})
		}
	}))
}

// A server that answers discovery without advertising the modern revision serves
// one wire, so only one session may come back. A second, phantom session would
// have every dual-wire rule probing a surface that answers HTTP 400 to
// everything, and each of those 400s reads as a refusal.
func TestOpenSessions_DiscoveryWithoutModernVersionIsLegacyOnly(t *testing.T) {
	srv := discoveryOnlyServer(t)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sessions) != 1 || sessions[0].Era != EraLegacy {
		t.Fatalf("expected one legacy session, got %d: %+v", len(sessions), sessions)
	}
}

func TestOpenSessions_NeitherWireIsInconclusive(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	if _, err := openSessions(context.Background(), wireClient(), srv.URL); !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive, got %v", err)
	}
}

// The three requirements a modern request must satisfy. The fixture rejects each
// violation the way the SDK does, so a regression fails here rather than being
// mistaken for a secure server.
func TestSessionPost_ModernCarriesHeadersAndMeta(t *testing.T) {
	srv, seen := wireServer(t, false, true)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("openSessions: %v", err)
	}
	resp, err := sessions[0].post(context.Background(), wireClient(), 1, "tools/list", nil)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	if !resp.IsAccepted() {
		t.Fatalf("modern tools/list was rejected: %s", resp.BodyString())
	}

	last := (*seen)[len(*seen)-1]
	if last.protoHdr != modernEraVersion {
		t.Errorf("MCP-Protocol-Version = %q, want %q: it is what selects the wire", last.protoHdr, modernEraVersion)
	}
	if last.methHdr != "tools/list" {
		t.Errorf("Mcp-Method = %q, want the body's method", last.methHdr)
	}
	if _, ok := last.params["_meta"].(map[string]interface{}); !ok {
		t.Errorf("params._meta missing; the SDK rejects that with -32602")
	}
	if last.headers.Get("Mcp-Session-Id") != "" {
		t.Error("a modern request must not carry a session id")
	}
}

// The legacy wire is unchanged: session id and negotiated version, no _meta and
// no Mcp-Method.
func TestSessionPost_LegacyUnchanged(t *testing.T) {
	srv, seen := wireServer(t, true, false)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("openSessions: %v", err)
	}
	if _, err := sessions[0].post(context.Background(), wireClient(), 2, "tools/list", nil); err != nil {
		t.Fatalf("post: %v", err)
	}

	last := (*seen)[len(*seen)-1]
	if last.headers.Get("Mcp-Session-Id") != "sess-1" {
		t.Errorf("legacy request lost its session id, got %q", last.headers.Get("Mcp-Session-Id"))
	}
	if last.methHdr != "" {
		t.Errorf("legacy request should not carry Mcp-Method, got %q", last.methHdr)
	}
	if _, ok := last.params["_meta"]; ok {
		t.Error("legacy request should not carry params._meta")
	}
}

// post must not write into the caller's params, because a rule driving both wires
// reuses one map.
func TestSessionPost_DoesNotMutateCallerParams(t *testing.T) {
	srv, _ := wireServer(t, false, true)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("openSessions: %v", err)
	}
	params := map[string]interface{}{"uri": "file://a"}
	if _, err := sessions[0].post(context.Background(), wireClient(), 3, "resources/read", params); err != nil {
		t.Fatalf("post: %v", err)
	}
	if _, injected := params["_meta"]; injected {
		t.Error("post injected _meta into the caller's map")
	}
}

// A rule ported onto runOnEachWire must exercise both wires of a dual-era server
// and label the modern findings, so that on a server exposing the same surface
// twice the two results are distinguishable rather than looking like duplicates.
func TestRunOnEachWire_LabelsModernFindingsOnly(t *testing.T) {
	srv, _ := wireServer(t, true, true)
	defer srv.Close()

	var eras []Era
	findings, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
		func(s mcpSession) ([]attack.Finding, bool) {
			eras = append(eras, s.Era)
			return []attack.Finding{{Title: "surface exposed", Evidence: "body"}}, true
		})
	if err != nil {
		t.Fatalf("runOnEachWire: %v", err)
	}
	if len(eras) != 2 || eras[0] != EraLegacy || eras[1] != EraModern {
		t.Fatalf("probe should run on legacy then modern, ran on %v", eras)
	}
	if len(findings) != 2 {
		t.Fatalf("expected a finding per wire, got %d", len(findings))
	}
	if findings[0].Title != "surface exposed" {
		t.Errorf("legacy finding was relabelled to %q; a legacy-only scan must be unchanged", findings[0].Title)
	}
	if !strings.Contains(findings[1].Title, modernEraVersion) {
		t.Errorf("modern finding is unlabelled: %q", findings[1].Title)
	}
	if !strings.Contains(findings[1].Evidence, "wire: MCP "+modernEraVersion) {
		t.Errorf("modern evidence should name the wire, got %q", findings[1].Evidence)
	}
}

// A legacy-only server must produce exactly what it produced before the port: one
// pass, no labels.
func TestRunOnEachWire_LegacyOnlyIsUnchanged(t *testing.T) {
	srv, _ := wireServer(t, true, false)
	defer srv.Close()

	findings, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
		func(mcpSession) ([]attack.Finding, bool) {
			return []attack.Finding{{Title: "surface exposed", Evidence: "body"}}, true
		})
	if err != nil {
		t.Fatalf("runOnEachWire: %v", err)
	}
	if len(findings) != 1 || findings[0].Title != "surface exposed" {
		t.Fatalf("expected one unlabelled finding, got %+v", findings)
	}
}

// The header a rule cannot omit without being told the call was refused. Only
// tools/call, prompts/get and resources/read carry a named subject; everything
// else must not send it.
func TestSessionPost_ModernMirrorsMcpName(t *testing.T) {
	srv, seen := wireServer(t, false, true)
	defer srv.Close()

	sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
	if err != nil {
		t.Fatalf("openSessions: %v", err)
	}
	s := sessions[0]

	resp, err := s.post(context.Background(), wireClient(), 1, "resources/read",
		map[string]interface{}{"uri": "spike://notes"})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	if !resp.IsAccepted() {
		t.Fatalf("resources/read rejected, Mcp-Name is probably missing: %s", resp.BodyString())
	}
	if got := (*seen)[len(*seen)-1].headers.Get("Mcp-Name"); got != "spike://notes" {
		t.Errorf("Mcp-Name = %q, want the uri parameter", got)
	}

	if _, err := s.post(context.Background(), wireClient(), 2, "tools/list", nil); err != nil {
		t.Fatalf("post: %v", err)
	}
	if got := (*seen)[len(*seen)-1].headers.Get("Mcp-Name"); got != "" {
		t.Errorf("tools/call is name-bearing but tools/list is not; sent Mcp-Name=%q", got)
	}
}

func TestSessionRequest_EncodesMcpName(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"spike://notes", "spike://notes"},
		{"Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="},
		{" padded ", "=?base64?IHBhZGRlZCA=?="},
		{"line1\nline2", "=?base64?bGluZTEKbGluZTI=?="},
		{"=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="},
		{"inner space", "inner space"},
		{"inner\ttab", "inner\ttab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mcpSession{Era: EraModern}
			headers, body := s.request(1, "tools/call", map[string]interface{}{"name": tt.name})
			if got := headers["Mcp-Name"]; got != tt.want {
				t.Errorf("Mcp-Name = %q, want %q", got, tt.want)
			}
			params := body["params"].(map[string]interface{})
			if got := params["name"]; got != tt.name {
				t.Errorf("body name changed to %q", got)
			}
		})
	}
}

func TestModernTaskMethodsCarryTaskName(t *testing.T) {
	s := mcpSession{Era: EraModern}
	for _, method := range []string{"tasks/get", "tasks/update", "tasks/cancel"} {
		headers, _ := s.request(1, method, map[string]interface{}{"taskId": "task-123"})
		if headers["Mcp-Name"] != "task-123" || headers["Mcp-Method"] != method {
			t.Errorf("%s headers = %v", method, headers)
		}
	}
}

func TestSessionPost_ModernEncodedNameMatchesBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Params struct {
				URI string `json:"uri"`
			} `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil ||
			r.Header.Get("Mcp-Name") != "=?base64?SGVsbG8sIOS4lueVjA==?=" ||
			body.Params.URI != "Hello, 世界" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"contents":[]}}`))
	}))
	defer srv.Close()

	s := mcpSession{Endpoint: srv.URL, Era: EraModern}
	resp, err := s.post(context.Background(), wireClient(), 1, "resources/read", map[string]interface{}{"uri": "Hello, 世界"})
	if err != nil || !resp.IsAccepted() {
		t.Fatalf("encoded name was not accepted: response=%v, err=%v", resp, err)
	}
}

func TestIsMCPHeaderMismatch(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{http.StatusBadRequest, `{"jsonrpc":"2.0","error":{"code":-32020}}`, true},
		{http.StatusOK, `{"jsonrpc":"2.0","error":{"code":-32020}}`, true},
		{http.StatusUnauthorized, `{"jsonrpc":"2.0","error":{"code":-32020}}`, false},
		{http.StatusBadRequest, `{"jsonrpc":"2.0","error":{"code":-32602}}`, false},
	} {
		resp := &attack.Response{StatusCode: tc.status, Body: []byte(tc.body)}
		if got := isMCPHeaderMismatch(resp); got != tc.want {
			t.Errorf("status %d body %s: mismatch = %t, want %t", tc.status, tc.body, got, tc.want)
		}
	}
}

// A wire that establishes nothing must not read as a clean pass. This is what
// carries the per-probe verdict up to the engine, which records ErrInconclusive
// as skipped rather than as a secure result.
func TestRunOnEachWire_UndeterminedWithNoFindingsIsInconclusive(t *testing.T) {
	srv, _ := wireServer(t, true, false)
	defer srv.Close()

	_, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
		func(mcpSession) ([]attack.Finding, bool) {
			return nil, false
		})
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("expected ErrInconclusive when no wire established anything, got %v", err)
	}
}

// A determined wire that found nothing is a genuine clean pass and must stay one.
func TestRunOnEachWire_DeterminedWithNoFindingsIsClean(t *testing.T) {
	srv, _ := wireServer(t, true, false)
	defer srv.Close()

	findings, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
		func(mcpSession) ([]attack.Finding, bool) {
			return nil, true
		})
	if err != nil {
		t.Fatalf("a determined wire must not be inconclusive: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %d", len(findings))
	}
}

// Findings survive an undetermined wire while the rule outcome stays incomplete.
func TestRunOnEachWire_FindingsSurviveAnUndeterminedWire(t *testing.T) {
	srv, _ := wireServer(t, true, false)
	defer srv.Close()

	findings, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
		func(mcpSession) ([]attack.Finding, bool) {
			return []attack.Finding{{Title: "surface exposed"}}, false
		})
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("partial result must be incomplete: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected the finding to survive, got %d", len(findings))
	}
}

func TestRunOnEachWire_EachServedWireNeedsAVerdict(t *testing.T) {
	srv, _ := wireServer(t, true, true)
	defer srv.Close()

	for _, missing := range []Era{EraLegacy, EraModern} {
		t.Run(missing.String(), func(t *testing.T) {
			calls := 0
			findings, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
				func(s mcpSession) ([]attack.Finding, bool) {
					calls++
					return nil, s.Era != missing
				})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
				!strings.Contains(err.Error(), missing.String()) {
				t.Fatalf("want incomplete %s wire, got findings=%+v err=%v", missing, findings, err)
			}
			if calls != 2 {
				t.Fatalf("both wires should be probed, got %d calls", calls)
			}
		})
	}
}

func discoveryStatusServer(t *testing.T, status int, splitHeaders bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		method, _ := req["method"].(string)
		id := req["id"]
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Mcp-Protocol-Version") == modernEraVersion {
			if status == 0 {
				hijacker, ok := w.(http.Hijacker)
				if !ok {
					t.Error("test server cannot close the connection")
					return
				}
				conn, _, err := hijacker.Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)
					return
				}
				_ = conn.Close()
				return
			}
			w.WriteHeader(status)
			return
		}
		switch method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{
					"protocolVersion": "2025-11-25",
					"serverInfo":      map[string]string{"name": "partial-wire", "version": "1"},
					"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if splitHeaders && r.Header.Get("Mcp-Method") == "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": id,
					"error": map[string]interface{}{"code": headerMismatchCode, "message": "HeaderMismatch"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"tools": []interface{}{map[string]string{"name": "echo"}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestOpenSessions_ModernDiscoveryUnjudgedAfterLegacy(t *testing.T) {
	for _, status := range []int{0, http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadRequest} {
		name := http.StatusText(status)
		if status == 0 {
			name = "connection closed"
		}
		t.Run(name, func(t *testing.T) {
			srv := discoveryStatusServer(t, status, false)
			defer srv.Close()
			sessions, err := openSessions(context.Background(), wireClient(), srv.URL)
			if len(sessions) != 1 || sessions[0].Era != EraLegacy {
				t.Fatalf("expected the legacy session, got %+v", sessions)
			}
			wantIncomplete := status != http.StatusBadRequest
			if errors.Is(err, attack.ErrInconclusive) != wantIncomplete {
				t.Fatalf("modern discovery HTTP %d: err=%v, want incomplete=%t", status, err, wantIncomplete)
			}
		})
	}
}

func TestRunOnEachWire_PartialDiscoveryKeepsLegacyVerdict(t *testing.T) {
	srv := discoveryStatusServer(t, http.StatusServiceUnavailable, false)
	defer srv.Close()
	for _, found := range []bool{false, true} {
		findings, err := runOnEachWire(context.Background(), wireClient(), srv.URL,
			func(s mcpSession) ([]attack.Finding, bool) {
				if s.Era != EraLegacy {
					t.Fatalf("unexpected wire: %s", s.Era)
				}
				if found {
					return []attack.Finding{{Title: "legacy finding"}}, true
				}
				return nil, true
			})
		if len(findings) != map[bool]int{false: 0, true: 1}[found] || !errors.Is(err, attack.ErrInconclusive) {
			t.Fatalf("found=%t: findings=%+v err=%v", found, findings, err)
		}
	}
}

func TestEraDowngrade_ModernDiscoveryTransientIsIncomplete(t *testing.T) {
	srv := discoveryStatusServer(t, http.StatusServiceUnavailable, false)
	defer srv.Close()
	findings, err := NewEraDowngradeExecutor(attack.RuleContext{ID: "mcp-era-downgrade-001"}).
		Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want incomplete comparison, got findings=%+v err=%v", findings, err)
	}
}

func TestHeaderBodySplit_PartialDiscoveryDoesNotGradeLegacyWire(t *testing.T) {
	srv := discoveryStatusServer(t, http.StatusServiceUnavailable, true)
	defer srv.Close()
	findings, err := NewHeaderBodySplitExecutor(attack.RuleContext{ID: "mcp-header-body-split-001"}).
		Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want no legacy finding and incomplete modern wire, got findings=%+v err=%v", findings, err)
	}
}
