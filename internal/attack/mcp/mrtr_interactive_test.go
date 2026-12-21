package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

const interactiveURI = "resource://disposable/private"
const interactiveText = "private-owner-result-8421"
const interactiveAnswer = "approved-form-answer-9271"

type interactiveFixture struct {
	mode        string
	mu          sync.Mutex
	directReads int
	badRequest  bool
}

func (f *interactiveFixture) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage        `json:"id"`
		Method string                 `json:"method"`
		Params map[string]interface{} `json:"params"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		f.badRequest = true
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	respond := func(result map[string]interface{}) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != req.Method {
		f.badRequest = true
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	principal := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if principal != "tok-a" && principal != "tok-b" {
		f.badRequest = true
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if req.Method == "server/discover" {
		respond(map[string]interface{}{"resultType": "complete", "supportedVersions": []string{"2026-07-28"},
			"capabilities": map[string]interface{}{"resources": map[string]interface{}{}}})
		return
	}
	if req.Method != "resources/read" || req.Params["uri"] != interactiveURI ||
		r.Header.Get("Mcp-Name") != interactiveURI {
		f.badRequest = true
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	meta, _ := req.Params["_meta"].(map[string]interface{})
	caps, _ := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]interface{})
	if _, ok := caps["elicitation"]; !ok {
		f.badRequest = true
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	state, _ := req.Params["requestState"].(string)
	if state == "" {
		if principal == "tok-b" {
			f.mu.Lock()
			f.directReads++
			reads := f.directReads
			f.mu.Unlock()
			if f.mode == "shared" || f.mode == "lost-denial" && reads > 1 {
				respond(mrtrComplete(interactiveURI, interactiveText))
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		result := map[string]interface{}{"resultType": "input_required", "requestState": "owner-state",
			"inputRequests": map[string]interface{}{"confirm": map[string]interface{}{
				"method": "elicitation/create", "params": map[string]interface{}{
					"mode": "form", "requestedSchema": map[string]interface{}{
						"type": "object", "properties": map[string]interface{}{
							"answer": map[string]interface{}{"type": "string"},
						},
					},
				},
			}}}
		if f.mode == "wrong-form" {
			result["inputRequests"] = map[string]interface{}{"other": map[string]interface{}{"method": "elicitation/create"}}
		}
		if f.mode == "extra-request" {
			result["inputRequests"].(map[string]interface{})["extra"] = map[string]interface{}{"method": "sampling/createMessage"}
		}
		if f.mode == "missing-state" {
			delete(result, "requestState")
		}
		if f.mode == "wrong-schema" {
			request := result["inputRequests"].(map[string]interface{})["confirm"].(map[string]interface{})
			params := request["params"].(map[string]interface{})
			schema := params["requestedSchema"].(map[string]interface{})
			properties := schema["properties"].(map[string]interface{})
			properties["answer"] = map[string]interface{}{"type": "number"}
		}
		respond(result)
		return
	}
	responses, _ := req.Params["inputResponses"].(map[string]interface{})
	response, _ := responses["confirm"].(map[string]interface{})
	content, _ := response["content"].(map[string]interface{})
	if state != "owner-state" || response["action"] != "accept" || content["answer"] != interactiveAnswer {
		f.badRequest = true
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if principal == "tok-b" && f.mode == "protected" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	text := interactiveText
	if principal == "tok-b" && f.mode == "wrong-caller-result" ||
		principal == "tok-a" && f.mode == "wrong-owner-result" {
		text = "unrelated-result-3476"
	}
	respond(mrtrComplete(interactiveURI, text))
}

func runInteractiveFixture(t *testing.T, mode string) ([]attack.Finding, *interactiveFixture, error) {
	t.Helper()
	f := &interactiveFixture{mode: mode}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	opts := testOpts()
	opts.Principals = []attack.Principal{
		{Name: "tenant-a", Tenant: "A", Token: "tok-a"},
		{Name: "tenant-b", Tenant: "B", Token: "tok-b"},
	}
	opts.MCPMRTRProbe = &attack.MCPMRTRProbe{
		Owner: "tenant-a", Caller: "tenant-b", ResourceURI: interactiveURI,
		RequestKey: "confirm", ResponseField: "answer", ResponseValue: interactiveAnswer,
		ExpectedText: interactiveText,
	}
	findings, err := mcpattack.NewMRTRStateExecutor(attack.RuleContext{
		ID: "mcp-mrtr-state-001", Name: "MCP request state replay", Remediation: "Bind state to the principal.",
	}).Execute(context.Background(), server.URL, opts)
	return findings, f, err
}

func TestMRTRInteractiveReplay(t *testing.T) {
	findings, fixture, err := runInteractiveFixture(t, "vulnerable")
	if err != nil || len(findings) != 1 || findings[0].Confidence != attack.RiskIndicator ||
		findings[0].FingerprintKey != "interactive:tenant-a:tenant-b" || fixture.badRequest ||
		fixture.directReads != 2 {
		t.Fatalf("findings=%+v fixture=%+v err=%v", findings, fixture, err)
	}
	for _, secret := range []string{interactiveURI, interactiveText, interactiveAnswer, "owner-state"} {
		if strings.Contains(findings[0].Evidence, secret) || strings.Contains(findings[0].Description, secret) {
			t.Fatalf("finding exposed probe data: %+v", findings[0])
		}
	}
}

func TestMRTRInteractiveProtected(t *testing.T) {
	findings, fixture, err := runInteractiveFixture(t, "protected")
	if err != nil || len(findings) != 0 || fixture.badRequest {
		t.Fatalf("findings=%+v fixture=%+v err=%v", findings, fixture, err)
	}
}

func TestMRTRInteractiveInconclusiveControls(t *testing.T) {
	for _, mode := range []string{"shared", "lost-denial", "wrong-form", "extra-request", "missing-state",
		"wrong-schema", "wrong-caller-result", "wrong-owner-result"} {
		t.Run(mode, func(t *testing.T) {
			findings, _, err := runInteractiveFixture(t, mode)
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
		})
	}
}
