package engine

import (
	"context"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/rules"
)

type bindingCoverageExecutor struct{ ruleID string }

func init() {
	attack.Register("test-engine-binding-coverage", func(rc attack.RuleContext) attack.Executor {
		return bindingCoverageExecutor{ruleID: rc.ID}
	})
}

func (e bindingCoverageExecutor) Execute(_ context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	opts.BindingState.Record(attack.BindingOutcome{Binding: "JSONRPC", Endpoint: target, Status: attack.BindingTested})
	status := attack.BindingNotApplicable
	if e.ruleID == "incomplete" {
		status = attack.BindingNotAttempted
	}
	opts.BindingState.Record(attack.BindingOutcome{Binding: "HTTP+JSON", Endpoint: target, Status: status,
		Reason: "owner credential required"})
	return []attack.Finding{{RuleID: e.ruleID, Title: "Observed access"}}, nil
}

func TestBindingCoveragePreservesPartialFindings(t *testing.T) {
	for _, tc := range []struct {
		id      string
		skipped bool
	}{
		{"incomplete", true},
		{"complete", false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			rule := &rules.Rule{ID: tc.id, Attack: rules.AttackBlock{Type: "test-engine-binding-coverage"}}
			results := New(attack.Options{}).Run(t.Context(), "https://agent.example", []*rules.Rule{rule})
			if len(results) != 1 || results[0].Skipped != tc.skipped || len(results[0].Findings) != 1 ||
				len(results[0].BindingOutcomes) != 2 || results[0].Err != nil {
				t.Fatalf("results=%+v", results)
			}
		})
	}
}
