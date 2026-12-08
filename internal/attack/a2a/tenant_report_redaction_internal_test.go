package a2a

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestTenantRouteFindingsRedactQueryAndKeepIdentity(t *testing.T) {
	e := NewMultiTenantIsolationExecutor(attack.RuleContext{ID: "a2a-multitenant-isolation-001"})
	owner := attack.Principal{Name: "owner", Tenant: "A"}
	reader := attack.Principal{Name: "reader", Tenant: "B"}
	first := e.crossBindingFinding("JSON-RPC to HTTP+JSON",
		"https://agent.example/rpc?token=route-secret-one",
		"https://agent.example/rest?token=route-secret-one", owner, reader, tenantRead{method: "GET /tasks/{id}"}, crossBindingRoutePair{})
	second := e.crossBindingFinding("JSON-RPC to HTTP+JSON",
		"https://agent.example/rpc?token=route-secret-two",
		"https://agent.example/rest?token=route-secret-two", owner, reader, tenantRead{method: "GET /tasks/{id}"}, crossBindingRoutePair{})
	if first.FingerprintKey != second.FingerprintKey {
		t.Fatalf("query changed finding identity: %q vs %q", first.FingerprintKey, second.FingerprintKey)
	}
	sameBinding := e.finding("https://agent.example/rpc?token=route-secret-one", "jsonrpc", reader, owner,
		tenantRead{method: "GetTask", location: "history"})
	for _, finding := range []attack.Finding{first, second, sameBinding} {
		output := fmt.Sprint(finding)
		if strings.Contains(output, "route-secret-") || !strings.Contains(finding.TargetURL, "REDACTED") {
			t.Fatalf("route query leaked into finding: %+v", finding)
		}
	}
}

func TestTaskSetupRedactsRouteAndServerMessage(t *testing.T) {
	response := &attack.Response{StatusCode: http.StatusOK, Body: []byte(`{"jsonrpc":"2.0","id":"test","error":{"code":-32001,"message":"unauthorized route-secret-reply"}}`)}
	observation := classifyTaskSetup("creating task", "https://agent.example/rpc?token=route-secret-url", true, response)
	if observation.rank != setupAuthRefused || strings.Contains(observation.reason, "route-secret-") ||
		!strings.Contains(observation.reason, "REDACTED") {
		t.Fatalf("task setup leaked route or server text: %+v", observation)
	}
}
