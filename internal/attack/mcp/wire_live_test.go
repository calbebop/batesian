//go:build integration

package mcp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

// The transport primitive was written from probing the official Python SDK, so
// this checks it against that SDK rather than only against a fixture that encodes
// the same understanding. It runs under the integration tag, alongside the era
// detection checks the weekly job already drives.
//
// Run it by hand with:
//
//	python testdata/mcp_modern_era_server.py &
//	BATESIAN_LIVE_MCP_ENDPOINT=http://127.0.0.1:7799/mcp \
//	  go test -tags=integration -run TestOpenSessions_Live ./internal/attack/mcp/

func TestOpenSessions_LiveDualEraServer(t *testing.T) {
	ep := os.Getenv(liveEndpointEnv)
	if ep == "" {
		t.Fatalf("%s must be set to the endpoint of a running modern-era server", liveEndpointEnv)
	}

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 20}, attack.NewVars("", ""))
	sessions, err := openSessions(context.Background(), client, ep)
	if err != nil {
		t.Fatalf("openSessions: %v", err)
	}

	// The SDK serves both eras from one server, which is the case a rule that
	// only walked the first wire would half-test.
	if len(sessions) != 2 {
		t.Fatalf("expected both wires from an SDK server, got %d: %+v", len(sessions), sessions)
	}

	for _, s := range sessions {
		resp, err := s.post(context.Background(), client, 1, "tools/list", nil)
		if err != nil {
			t.Fatalf("%v tools/list: %v", s.Era, err)
		}
		if !resp.IsAccepted() {
			t.Fatalf("%v tools/list rejected by the SDK: %s", s.Era, resp.BodyString())
		}
		if !resp.ContainsAny(`"tools"`) {
			t.Errorf("%v tools/list returned no tools: %s", s.Era, resp.BodyString())
		}
	}
}

// The TypeScript fixture exposes a harmless named tool. A modern call requires
// both Mcp-Method and Mcp-Name, while the legacy call uses its initialized session.
func TestNamedTool_LiveTypeScriptSDK(t *testing.T) {
	if os.Getenv("BATESIAN_LIVE_MCP_SDK") != "typescript" {
		t.Skip("requires the TypeScript SDK fixture")
	}

	sessions, err := openSessions(context.Background(), liveClient(), liveEndpoint(t))
	if err != nil {
		t.Fatalf("openSessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected both protocol eras, got %d", len(sessions))
	}
	for _, session := range sessions {
		resp, err := session.post(context.Background(), liveClient(), 2, "tools/call", map[string]interface{}{
			"name": "fixture_ping", "arguments": map[string]interface{}{},
		})
		if err != nil {
			t.Fatalf("%v tools/call: %v", session.Era, err)
		}
		if !resp.IsAccepted() || !resp.ContainsAny("fixture-pong") {
			t.Errorf("%v tools/call failed: %s", session.Era, resp.BodyString())
		}
	}
}

func TestSkillsIntegrity_LiveTypeScriptSDK(t *testing.T) {
	if os.Getenv("BATESIAN_LIVE_MCP_SDK") != "typescript" {
		t.Skip("requires the TypeScript SDK fixture")
	}

	endpoint := liveEndpoint(t)
	client := liveClient()
	session, ok, err := discoverModernWithCaps(context.Background(), client, endpoint, extensionClientCapabilities())
	if err != nil || !ok {
		t.Fatalf("modern discovery: %v", err)
	}
	list, err := extensionCall(context.Background(), client, session, 101, "skills/list", nil, false)
	if err != nil {
		t.Fatalf("skills/list: %v", err)
	}
	entries, ok := list["skills"].([]interface{})
	if !ok || len(entries) == 0 || len(parseSkill(entries[0]).resources) < 2 {
		t.Fatal("TypeScript SDK did not publish a skill with a supporting resource")
	}

	executor := NewExtensionConsistencyExecutor(attack.RuleContext{ID: "mcp-extension-consistency-001"})
	findings, err := executor.Execute(context.Background(), endpoint, attack.Options{TimeoutSeconds: 20})
	if err != nil || len(findings) != 0 {
		t.Fatalf("Skills integrity: findings=%v, err=%v", findings, err)
	}
}

func TestEventsConsistency_LiveEverything(t *testing.T) {
	if os.Getenv("BATESIAN_LIVE_MCP_SDK") != "everything" {
		t.Skip("requires the Everything server")
	}

	endpoint := liveEndpoint(t)
	client := liveClient()
	session, ok, err := discoverModernWithCaps(context.Background(), client, endpoint, extensionClientCapabilities())
	if err != nil || !ok {
		t.Fatalf("modern discovery: %v", err)
	}
	if _, advertised := extensionObject(session.RawInit)[eventsExtension]; !advertised {
		t.Fatal("Everything did not advertise Events")
	}
	list, err := extensionCall(context.Background(), client, session, 301, "events/list", nil, true)
	if err != nil {
		t.Fatalf("events/list: %v", err)
	}
	entries, ok := list["events"].([]interface{})
	if !ok || len(entries) < 2 {
		t.Fatalf("expected at least two event types, got %d", len(entries))
	}
	for _, entry := range entries {
		if issue := eventDescriptorIssue(entry); issue != "" {
			t.Fatalf("Everything event descriptor: %s", issue)
		}
	}

	executor := NewExtensionConsistencyExecutor(attack.RuleContext{ID: "mcp-extension-consistency-001"})
	findings, err := executor.Execute(context.Background(), endpoint, attack.Options{TimeoutSeconds: 20})
	if err != nil || len(findings) != 0 {
		t.Fatalf("Events consistency: findings=%v, err=%v", findings, err)
	}
}

func TestEventsHeader_LiveEverything(t *testing.T) {
	if os.Getenv("BATESIAN_LIVE_MCP_SDK") != "everything" {
		t.Skip("requires the Everything server")
	}

	endpoint := liveEndpoint(t)
	client := liveClient()
	session, ok, err := discoverModernWithCaps(context.Background(), client, endpoint, extensionClientCapabilities())
	if err != nil || !ok {
		t.Fatalf("modern discovery: %v", err)
	}
	if _, advertised := extensionObject(session.RawInit)[eventsExtension]; !advertised {
		t.Fatal("Everything did not advertise Events")
	}
	nonce, err := randomHex(16)
	if err != nil {
		t.Fatal(err)
	}
	name := "batesian-missing-event-" + nonce
	params := map[string]interface{}{"name": name, "arguments": map[string]interface{}{}, "cursor": nil}
	expected := map[string]bool{}
	for _, tc := range []struct {
		shape       func(map[string]string)
		fingerprint string
	}{
		{nil, ""},
		{func(h map[string]string) { h["Mcp-Name"] = name + "-different" }, "name:events/poll"},
		{func(h map[string]string) { delete(h, "Mcp-Name") }, "name:missing:events/poll"},
	} {
		resp, err := session.postShaping(context.Background(), client, 311, "events/poll", params, tc.shape)
		if err != nil || resp == nil {
			t.Fatalf("events/poll: %v", err)
		}
		body, parsed := parseResponseBody(resp.Body)
		if !parsed || !matchesRPCID(body, 311) || !validRPCError(body) {
			t.Fatalf("events/poll response: HTTP %d, %s", resp.StatusCode, resp.BodyString())
		}
		code := rpcErrorCode(body["error"].(map[string]interface{})["code"])
		switch {
		case resp.StatusCode == http.StatusOK && code == -32023:
			if tc.fingerprint != "" {
				expected[tc.fingerprint] = true
			}
		case tc.fingerprint != "" && resp.StatusCode == http.StatusBadRequest && code == headerMismatchCode:
		default:
			t.Fatalf("events/poll response: HTTP %d, %s", resp.StatusCode, resp.BodyString())
		}
	}

	executor := NewHeaderBodySplitExecutor(attack.RuleContext{ID: "mcp-header-body-split-001"})
	findings, err := executor.Execute(context.Background(), endpoint, attack.Options{TimeoutSeconds: 20})
	if err != nil && !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("header check: %v", err)
	}
	for _, finding := range findings {
		if !strings.HasSuffix(finding.FingerprintKey, "events/poll") {
			continue
		}
		if !expected[finding.FingerprintKey] || finding.Confidence != attack.RiskIndicator ||
			strings.Contains(finding.Evidence, "batesian-missing-event-") {
			t.Fatalf("Events header indicator: findings=%+v err=%v", findings, err)
		}
		delete(expected, finding.FingerprintKey)
	}
	if len(expected) != 0 {
		t.Fatalf("Events header indicator missing: %v; findings=%+v err=%v", expected, findings, err)
	}
}
