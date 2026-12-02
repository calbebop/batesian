// Package engine resolves and executes attack rules.
package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	attackpkg "github.com/calbebop/batesian/internal/attack"
	// Register built-in executors through their init functions.
	_ "github.com/calbebop/batesian/internal/attack/a2a"
	_ "github.com/calbebop/batesian/internal/attack/mcp"
	"github.com/calbebop/batesian/internal/rules"
	"github.com/calbebop/batesian/internal/severity"
)

// RunResult holds findings and the outcome of one rule. Partial findings may
// accompany a skipped or errored result.
type RunResult struct {
	Rule            *rules.Rule
	Findings        []attackpkg.Finding
	TargetObjects   []attackpkg.TargetObject
	BindingOutcomes []attackpkg.BindingOutcome
	Err             error
	Skipped         bool
	SkipMsg         string
	BudgetExceeded  bool
}

var errScanBudget = errors.New("scan budget exhausted")

// ScanBudgetExhausted reports whether any rule stopped because of the budget.
func ScanBudgetExhausted(results []RunResult) bool {
	for _, result := range results {
		if result.BudgetExceeded {
			return true
		}
	}
	return false
}

// Engine executes rules against a target.
type Engine struct {
	opts attackpkg.Options
}

// New copies caller-owned option slices and principal headers.
func New(opts attackpkg.Options) *Engine {
	return &Engine{opts: cloneOptions(opts)}
}

func cloneOptions(opts attackpkg.Options) attackpkg.Options {
	opts.OAuthOrigins = slices.Clone(opts.OAuthOrigins)
	opts.MCPScopeTools = slices.Clone(opts.MCPScopeTools)
	opts.MCPInvokeTools = slices.Clone(opts.MCPInvokeTools)
	opts.Principals = slices.Clone(opts.Principals)
	opts.ExpectedDenials = slices.Clone(opts.ExpectedDenials)
	for i := range opts.Principals {
		opts.Principals[i].Headers = maps.Clone(opts.Principals[i].Headers)
	}
	return opts
}

// planEntry pairs a rule with its resolved executor (nil when the attack type
// has no registered executor, in which case the rule is skipped).
type planEntry struct {
	rule     *rules.Rule
	executor attackpkg.Executor
}

// Run executes a slice of rules against target and returns all results.
//
// Producers run before consumers against a shared blackboard. Rule errors are
// captured in RunResult instead of aborting the scan.
func (e *Engine) Run(ctx context.Context, target string, rs []*rules.Rule) []RunResult {
	return e.run(ctx, target, rs)
}

// RunWithBudget limits rule execution. Cleanup inside a rule may finish after the deadline.
func (e *Engine) RunWithBudget(ctx context.Context, target string, rs []*rules.Rule, budget time.Duration) []RunResult {
	if budget <= 0 {
		return e.run(ctx, target, rs)
	}
	limited, cancel := context.WithTimeoutCause(ctx, budget, errScanBudget)
	defer cancel()
	return e.run(limited, target, rs)
}

func (e *Engine) run(ctx context.Context, target string, rs []*rules.Rule) []RunResult {
	run := Engine{opts: cloneOptions(e.opts)}
	if run.opts.Discovery == nil {
		run.opts.Discovery = attackpkg.NewDiscoveryCache()
	}
	plan := make([]planEntry, 0, len(rs))
	for _, r := range rs {
		executor, err := resolveExecutor(r)
		if err != nil {
			// Keep a nil-executor entry so the rule still surfaces as Skipped,
			// preserving its position in the run order.
			plan = append(plan, planEntry{rule: r})
			continue
		}
		plan = append(plan, planEntry{rule: r, executor: executor})
	}

	plan = orderPlan(plan)

	bb := attackpkg.NewBlackboard()
	defer bb.Close()
	results := make([]RunResult, 0, len(plan))
	for _, entry := range plan {
		results = append(results, run.runOne(ctx, target, entry, bb))
	}
	return results
}

// runOne catches executor panics so the remaining rules can continue.
func (e *Engine) runOne(ctx context.Context, target string, entry planEntry, bb *attackpkg.Blackboard) (result RunResult) {
	r := entry.rule

	if entry.executor == nil {
		return RunResult{
			Rule:    r,
			Skipped: true,
			SkipMsg: fmt.Sprintf("no executor for attack type %q", r.Attack.Type),
		}
	}
	if ctx.Err() != nil {
		if errors.Is(context.Cause(ctx), errScanBudget) {
			return RunResult{Rule: r, Skipped: true, SkipMsg: "scan budget exhausted before rule started", BudgetExceeded: true}
		}
		return RunResult{Rule: r, Skipped: true, SkipMsg: "context cancelled before executor started"}
	}

	state := &attackpkg.TargetState{}
	bindingState := &attackpkg.BindingState{}
	opts := cloneOptions(e.opts)
	opts.TargetState = state
	opts.BindingState = bindingState
	defer func() {
		if p := recover(); p != nil {
			result = RunResult{
				Rule: r,
				Err:  fmt.Errorf("executor panicked: %v", p),
			}
		}
		result.TargetObjects = state.Snapshot()
		result.BindingOutcomes = bindingState.Snapshot()
	}()

	// In a dry run, label every request this rule records so the plan groups by rule.
	if e.opts.Recorder != nil {
		e.opts.Recorder.SetCurrentRule(r.ID)
	}

	var findings []attackpkg.Finding
	var err error
	if chained, ok := entry.executor.(attackpkg.ChainExecutor); ok {
		findings, err = chained.ExecuteChained(ctx, target, opts, bb)
	} else {
		findings, err = entry.executor.Execute(ctx, target, opts)
	}
	for i := range findings {
		findings[i].Confidence = findings[i].EffectiveConfidence()
		attackpkg.ApplyExpectedDenial(&findings[i], opts.ExpectedDenials)
	}
	if errors.Is(context.Cause(ctx), errScanBudget) {
		return RunResult{
			Rule: r, Findings: findings, Skipped: true,
			SkipMsg: "scan budget exhausted during rule", BudgetExceeded: true,
		}
	}
	if err == nil && ctx.Err() != nil {
		err = fmt.Errorf("%w: scan context %v", attackpkg.ErrInconclusive, ctx.Err())
	}
	if err == nil || errors.Is(err, attackpkg.ErrInconclusive) {
		for _, binding := range bindingState.Snapshot() {
			if binding.Status == attackpkg.BindingInconclusive || binding.Status == attackpkg.BindingNotAttempted {
				err = errors.Join(err, fmt.Errorf("%w: %s at %s: %s", attackpkg.ErrInconclusive,
					binding.Binding, binding.Endpoint, binding.Reason))
			}
		}
	}
	// An incomplete rule can still return findings from completed subchecks.
	if errors.Is(err, attackpkg.ErrInconclusive) {
		msg := "could not reach a testable endpoint"
		if detail := inconclusiveDetail(err); detail != "" {
			msg = "not tested: " + detail
		}
		return RunResult{
			Rule:     r,
			Findings: findings,
			Skipped:  true,
			SkipMsg:  msg,
		}
	}
	return RunResult{
		Rule:     r,
		Findings: findings,
		Err:      err,
	}
}

// orderPlan stably places artifact producers before consumers. Cyclic entries
// retain their original order and run with a partial blackboard.
func orderPlan(plan []planEntry) []planEntry {
	n := len(plan)
	if n < 2 {
		return plan
	}

	produces := make([]map[attackpkg.ArtifactKind]bool, n)
	requires := make([]map[attackpkg.ArtifactKind]bool, n)
	hasDeps := false
	for i, entry := range plan {
		produces[i] = map[attackpkg.ArtifactKind]bool{}
		requires[i] = map[attackpkg.ArtifactKind]bool{}
		dep, ok := entry.executor.(attackpkg.Dependencies)
		if !ok {
			continue
		}
		for _, k := range dep.Produces() {
			produces[i][k] = true
		}
		for _, k := range dep.Requires() {
			requires[i][k] = true
			hasDeps = true
		}
	}
	// Fast path: nothing declares a requirement, so original order stands.
	if !hasDeps {
		return plan
	}

	// Build edges producer->consumer and in-degrees.
	indegree := make([]int, n)
	adj := make([][]int, n)
	for j := 0; j < n; j++ {
		for k := range requires[j] {
			for i := 0; i < n; i++ {
				if i != j && produces[i][k] {
					adj[i] = append(adj[i], j)
					indegree[j]++
				}
			}
		}
	}

	ordered := make([]planEntry, 0, n)
	done := make([]bool, n)
	for len(ordered) < n {
		// Pick the lowest-index ready node for stable ordering.
		next := -1
		for i := 0; i < n; i++ {
			if !done[i] && indegree[i] == 0 {
				next = i
				break
			}
		}
		if next == -1 {
			// Cycle: append all remaining nodes in original order.
			for i := 0; i < n; i++ {
				if !done[i] {
					ordered = append(ordered, plan[i])
					done[i] = true
				}
			}
			break
		}
		ordered = append(ordered, plan[next])
		done[next] = true
		indegree[next] = -1 // remove from future consideration
		for _, j := range adj[next] {
			if !done[j] {
				indegree[j]--
			}
		}
	}
	return ordered
}

// resolveExecutor maps a rule's attack type to the corresponding Executor via
// the attack registry. It converts rules.Rule into attack.RuleContext to avoid
// an import cycle between the rules and attack packages.
func resolveExecutor(r *rules.Rule) (attackpkg.Executor, error) {
	rc := attackpkg.RuleContext{
		ID:          r.ID,
		Name:        r.Info.Name,
		Severity:    r.Info.Severity,
		Remediation: r.Remediation,
	}
	ctor, ok := attackpkg.Resolve(r.Attack.Type)
	if !ok {
		return nil, fmt.Errorf("unknown attack type %q", r.Attack.Type)
	}
	return ctor(rc), nil
}

// TotalFindings counts the total number of findings across all results.
func TotalFindings(results []RunResult) int {
	n := 0
	for _, r := range results {
		n += len(r.Findings)
	}
	return n
}

// FindingsBySeverity groups known severities canonically and unknown values under "".
func FindingsBySeverity(results []RunResult) map[string][]attackpkg.Finding {
	out := make(map[string][]attackpkg.Finding)
	for _, r := range results {
		for _, f := range r.Findings {
			out[severity.Canonical(f.Severity)] = append(out[severity.Canonical(f.Severity)], f)
		}
	}
	return out
}

// inconclusiveDetail extracts a reason appended to ErrInconclusive.
func inconclusiveDetail(err error) string {
	full := err.Error()
	base := attackpkg.ErrInconclusive.Error()
	if !strings.HasPrefix(full, base) {
		return ""
	}
	return strings.TrimPrefix(strings.TrimPrefix(full, base), ": ")
}
