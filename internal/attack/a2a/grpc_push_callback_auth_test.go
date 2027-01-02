package a2a_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	attacka2a "github.com/calbebop/batesian/internal/attack/a2a"
)

func grpcPushCallbackRule() attack.RuleContext {
	return attack.RuleContext{
		ID: "a2a-grpc-push-callback-auth-001", Name: "A2A gRPC Push Callback Authentication",
		Severity: "high", Remediation: "Send the configured Bearer credential.",
	}
}

func TestGRPCPushCallbackAuthOfficialSDK(t *testing.T) {
	for _, tc := range []struct {
		mode         string
		tenant       string
		findings     int
		inconclusive bool
		readback     string
	}{
		{mode: "push-callback-secure"},
		{mode: "push-callback-missing", findings: 1, readback: "returned"},
		{mode: "push-callback-wrong", findings: 1, readback: "returned"},
		{mode: "scoped-push-callback-missing", tenant: "route-a", findings: 1, readback: "returned"},
		{mode: "push-callback-no-control", inconclusive: true},
		{mode: "push-callback-no-probe", inconclusive: true},
		{mode: "push-callback-wrong-task", inconclusive: true},
		{mode: "push-callback-dropped-auth", findings: 1, readback: "no authentication returned"},
		{mode: "push-callback-withheld-secure"},
		{mode: "push-callback-withheld-missing", findings: 1, readback: "withheld"},
		{mode: "push-callback-masked-secure"},
		{mode: "push-callback-masked-missing", findings: 1, readback: "changed"},
		{mode: "push-callback-masked-no-probe", inconclusive: true},
		{mode: "push-callback-no-auth-secure"},
		{mode: "push-callback-no-auth-missing", findings: 1, readback: "no authentication returned"},
		{mode: "push-callback-no-task-marker", inconclusive: true},
		{mode: "push-no-capability"},
		{mode: "push-card-mismatch", inconclusive: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			target, grpcTarget, fixture, _ := newGRPCTaskFixture(t, tc.mode)
			state := &attack.TargetState{}
			opts := attack.Options{A2AGRPCTarget: grpcTarget,
				Principals: []attack.Principal{{Name: "owner", Token: "token-a", Tenant: tc.tenant}}, TargetState: state}
			findings, err := attacka2a.NewGRPCPushCallbackAuthExecutor(grpcPushCallbackRule()).Execute(t.Context(), target, opts)
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive ||
				(!tc.inconclusive && err != nil) {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			if strings.Contains(tc.mode, "push-callback-") {
				var tasks, cleaned int
				for _, object := range state.Snapshot() {
					if object.Kind == "a2a_task" {
						tasks++
					}
					if object.Kind == "a2a_push_config" && object.Cleanup == attack.CleanupCompleted {
						cleaned++
					}
				}
				wantCleaned := 2
				if tc.mode == "push-callback-no-task-marker" {
					wantCleaned = 0
				}
				if tasks != 1 || cleaned != wantCleaned {
					t.Fatalf("task or push cleanup missing: %+v", state.Snapshot())
				}
			}
			for _, finding := range findings {
				if finding.Confidence != attack.ConfirmedExploit || finding.Severity != "high" ||
					!strings.Contains(finding.Evidence, "Bearer credential readback: "+tc.readback+"\n") ||
					!strings.Contains(finding.Evidence, "delivery control: received") ||
					strings.Count(finding.Evidence, "deleted after probe") != 2 {
					t.Fatalf("finding lacks control or cleanup evidence: %+v", finding)
				}
			}
			report, marshalErr := json.Marshal(findings)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			output := string(report)
			if err != nil {
				output += err.Error()
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			for _, configs := range fixture.pushConfigs {
				if len(configs) != 0 {
					t.Fatal("scanner-created push configs remained")
				}
			}
			private := append([]string{"token-a", "masked-token-canary", "masked-credential-canary", "wrong-credential"}, fixture.pushCallbackPrivate...)
			for _, value := range private {
				if value != "" && strings.Contains(output, value) {
					t.Fatal("private callback data leaked into findings or error")
				}
			}
		})
	}
}

func TestGRPCPushCallbackAuthRequiresLocalOptIn(t *testing.T) {
	target, grpcTarget, fixture, cardReads := newGRPCTaskFixture(t, "push-callback-missing")
	exec := attacka2a.NewGRPCPushCallbackAuthExecutor(grpcPushCallbackRule())
	for _, opts := range []attack.Options{
		{Principals: []attack.Principal{{Token: "token-a"}}},
		{A2AGRPCTarget: grpcTarget, OOBListenerURL: "https://collector.example",
			Principals: []attack.Principal{{Token: "token-a"}}},
		{A2AGRPCTarget: grpcTarget},
	} {
		findings, err := exec.Execute(t.Context(), target, opts)
		if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
			t.Fatalf("unconfigured probe ran: findings=%+v err=%v", findings, err)
		}
	}
	fixture.mu.Lock()
	calls := fixture.calls
	fixture.mu.Unlock()
	if calls != 0 || cardReads.Load() != 0 {
		t.Fatalf("unconfigured probe contacted target: gRPC calls=%d card reads=%d", calls, cardReads.Load())
	}
}

func TestGRPCPushCallbackAuthGlobalToken(t *testing.T) {
	target, grpcTarget, _, _ := newGRPCTaskFixture(t, "push-callback-secure")
	findings, err := attacka2a.NewGRPCPushCallbackAuthExecutor(grpcPushCallbackRule()).Execute(t.Context(),
		target, attack.Options{A2AGRPCTarget: grpcTarget, Token: "token-a"})
	if err != nil || len(findings) != 0 {
		t.Fatalf("global bearer control failed: findings=%+v err=%v", findings, err)
	}
}
