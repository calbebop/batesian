package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

const (
	pollEventName = "private.item.changed"
	pollMarker    = "private-test-marker-12345"
)

type eventsPollFixture struct {
	mu       sync.Mutex
	mode     string
	booted   map[string]bool
	polled   map[string]int
	triggers int
	badWire  bool
}

func (f *eventsPollFixture) serve(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ID     interface{}            `json:"id"`
		Method string                 `json:"method"`
		Params map[string]interface{} `json:"params"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	principal := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if principal != "owner-token" && principal != "caller-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	meta, _ := request.Params["_meta"].(map[string]interface{})
	clientCaps, _ := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]interface{})
	clientExtensions, _ := clientCaps["extensions"].(map[string]interface{})
	_, eventsCapable := clientExtensions["io.modelcontextprotocol/events"]
	requiresEventsCap := request.Method == "server/discover" || strings.HasPrefix(request.Method, "events/")
	if r.Header.Get("Mcp-Method") != request.Method ||
		r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
		meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" ||
		requiresEventsCap && !eventsCapable {
		f.mu.Lock()
		f.badWire = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	respond := func(result map[string]interface{}) {
		result["resultType"] = "complete"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": request.ID, "result": result,
		})
	}
	switch request.Method {
	case "server/discover":
		extensions := map[string]interface{}{"io.modelcontextprotocol/events": map[string]interface{}{}}
		if f.mode == "no-extension" {
			extensions = map[string]interface{}{}
		}
		if f.mode == "bad-settings" {
			extensions["io.modelcontextprotocol/events"] = nil
		}
		respond(map[string]interface{}{"supportedVersions": []string{"2026-07-28"},
			"capabilities": map[string]interface{}{"extensions": extensions, "tools": map[string]interface{}{}}})
	case "events/list":
		if f.mode == "caller-unlisted" && principal == "caller-token" {
			respond(map[string]interface{}{"events": []interface{}{}})
			return
		}
		delivery := []string{"poll"}
		if f.mode == "no-poll" {
			delivery = []string{"push"}
		}
		respond(map[string]interface{}{"events": []interface{}{map[string]interface{}{
			"name": pollEventName, "delivery": delivery,
			"inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"scope": map[string]interface{}{"type": "string", "x-mcp-header": "Scope"},
			}},
			"payloadSchema": map[string]interface{}{"type": "object"},
		}}})
	case "events/poll":
		if r.Header.Get("Mcp-Name") != pollEventName || r.Header.Get("Mcp-Param-Scope") != "private" ||
			request.Params["name"] != pollEventName {
			f.mu.Lock()
			f.badWire = true
			f.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if request.Params["cursor"] == nil {
			f.booted[principal] = true
			cursor := principal + "-0"
			if f.mode == "null-cursor" {
				respond(map[string]interface{}{"events": []interface{}{}, "cursor": nil, "truncated": false, "hasMore": false})
				return
			}
			respond(map[string]interface{}{"events": []interface{}{}, "cursor": cursor, "truncated": false, "hasMore": false})
			return
		}
		if !f.booted[principal] || f.triggers != 1 ||
			request.Params["cursor"] != principal+"-"+strconv.Itoa(f.polled[principal]) {
			f.badWire = true
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.polled[principal]++
		events := []interface{}{}
		if f.mode == "backlog" && f.polled[principal] == 1 {
			events = []interface{}{map[string]interface{}{
				"eventId": "unrelated", "name": pollEventName,
				"timestamp": "2026-12-09T11:59:00Z", "data": map[string]interface{}{"marker": "unrelated"},
			}}
		}
		if (f.mode == "backlog" && f.polled[principal] == 2 || f.mode != "backlog" && f.polled[principal] == 1) &&
			(principal == "owner-token" && f.mode != "no-owner-event" || principal == "caller-token" && f.mode != "protected") {
			marker := pollMarker
			if principal == "caller-token" && f.mode == "wrong-marker" {
				marker = "different-private-marker"
			}
			name := pollEventName
			if principal == "caller-token" && f.mode == "wrong-name" {
				name = "other.event"
			}
			events = []interface{}{map[string]interface{}{
				"eventId": "event-1", "name": name, "timestamp": "2026-12-09T12:00:00Z",
				"data": map[string]interface{}{"nested": map[string]interface{}{"marker": marker}},
			}}
		}
		respond(map[string]interface{}{"events": events, "cursor": principal + "-" + strconv.Itoa(f.polled[principal]),
			"truncated": f.mode == "truncated", "hasMore": f.mode == "backlog" && f.polled[principal] == 1})
	case "tools/list":
		respond(map[string]interface{}{"tools": []interface{}{map[string]interface{}{
			"name": "seed_event", "inputSchema": map[string]interface{}{
				"type": "object", "properties": map[string]interface{}{
					"value": map[string]interface{}{"type": "string", "x-mcp-header": "Value"},
				},
			},
		}}})
	case "tools/call":
		args, _ := request.Params["arguments"].(map[string]interface{})
		if principal != "owner-token" || r.Header.Get("Mcp-Name") != "seed_event" ||
			r.Header.Get("Mcp-Param-Value") != pollMarker || args["value"] != pollMarker {
			f.mu.Lock()
			f.badWire = true
			f.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		if !f.booted["owner-token"] || !f.booted["caller-token"] {
			f.badWire = true
		}
		f.triggers++
		f.mu.Unlock()
		respond(map[string]interface{}{"isError": f.mode == "trigger-error", "content": []interface{}{}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func runEventsPollFixture(t *testing.T, mode string) ([]attack.Finding, *eventsPollFixture, error) {
	t.Helper()
	fixture := &eventsPollFixture{mode: mode, booted: map[string]bool{}, polled: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(fixture.serve))
	t.Cleanup(server.Close)
	opts := testOpts()
	opts.TimeoutSeconds = 1
	opts.Principals = []attack.Principal{
		{Name: "owner", Token: "owner-token"}, {Name: "caller", Token: "caller-token"},
	}
	opts.MCPEventsPollProbe = &attack.MCPEventsPollProbe{
		Owner: "owner", Caller: "caller", EventName: pollEventName,
		EventArguments: map[string]interface{}{"scope": "private"},
		TriggerTool:    "seed_event", TriggerArguments: map[string]interface{}{"value": pollMarker},
		PrivateMarker: pollMarker,
	}
	findings, err := mcpattack.NewEventsPollScopeExecutor(attack.RuleContext{
		ID: "mcp-events-poll-scope-001", Name: "MCP Events poll scope", Remediation: "Authorize poll delivery.",
	}).Execute(context.Background(), server.URL, opts)
	return findings, fixture, err
}

func TestEventsPollScope_MarkedCrossPrincipalEvent(t *testing.T) {
	findings, fixture, err := runEventsPollFixture(t, "leak")
	if err != nil || len(findings) != 1 || findings[0].Confidence != attack.RiskIndicator {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	encoded, _ := json.Marshal(findings)
	for _, secret := range []string{pollMarker, "owner-token", "caller-token", "owner-token-0", "caller-token-0"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("finding disclosed event or credential: %s", encoded)
		}
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.triggers != 1 || fixture.badWire {
		t.Fatalf("triggers=%d badWire=%v", fixture.triggers, fixture.badWire)
	}
}

func TestEventsPollScope_Backlog(t *testing.T) {
	findings, fixture, err := runEventsPollFixture(t, "backlog")
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.polled["owner-token"] != 2 || fixture.polled["caller-token"] != 2 || fixture.badWire {
		t.Fatalf("polls=%v badWire=%v", fixture.polled, fixture.badWire)
	}
}

func TestEventsPollScope_Incomplete(t *testing.T) {
	for _, tc := range []struct {
		mode     string
		triggers int
	}{
		{"protected", 1}, {"wrong-marker", 1}, {"wrong-name", 1},
		{"no-owner-event", 1}, {"truncated", 1}, {"trigger-error", 1},
		{"no-poll", 0}, {"caller-unlisted", 0}, {"no-extension", 0},
		{"bad-settings", 0}, {"null-cursor", 0},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			findings, fixture, err := runEventsPollFixture(t, tc.mode)
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if fixture.triggers != tc.triggers || fixture.badWire {
				t.Fatalf("triggers=%d badWire=%v", fixture.triggers, fixture.badWire)
			}
		})
	}
}
