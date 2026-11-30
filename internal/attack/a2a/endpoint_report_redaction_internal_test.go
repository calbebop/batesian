package a2a

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestTaskProbeReportsRedactEndpointQuery(t *testing.T) {
	const endpoint = "https://agent.example/rpc?token=route-query-canary"
	const secret = "route-query-canary"
	response := &attack.Response{StatusCode: http.StatusOK}
	batch := NewBatchBypassExecutor(attack.RuleContext{ID: "batch"})
	context := NewContextFixationExecutor(attack.RuleContext{ID: "context"})
	findings := append(batch.finding(endpoint, "v1", response, response, batchTaskReturned, false),
		batch.confirmedFinding(endpoint, "v1", "history", response, response)...)
	findings = append(findings, context.finding(endpoint, attack.Principal{Name: "A"}, attack.Principal{Name: "B"}))
	for _, finding := range findings {
		if strings.Contains(fmt.Sprint(finding), secret) || !strings.Contains(finding.TargetURL, "REDACTED") {
			t.Fatalf("endpoint query leaked into finding: %+v", finding)
		}
	}

	setup := classifyRESTPushTaskSetup("creating task", endpoint, true,
		&attack.Response{StatusCode: http.StatusBadGateway})
	if strings.Contains(setup.reason, secret) || !strings.Contains(setup.reason, "REDACTED") {
		t.Fatalf("endpoint query leaked into setup reason: %s", setup.reason)
	}
}
