package mcp

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// ToolsUnauthExecutor checks whether tools/list exposes tool definitions
// without authentication. It does not invoke tools.
type ToolsUnauthExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-tools-unauth", func(rc attack.RuleContext) attack.Executor { return NewToolsUnauthExecutor(rc) })
}

func NewToolsUnauthExecutor(r attack.RuleContext) *ToolsUnauthExecutor {
	return &ToolsUnauthExecutor{rule: r}
}

func (e *ToolsUnauthExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// The rule tests access without credentials.
	client := attack.NewUnauthHTTPClient(opts, vars)

	// A server may expose tools on both protocol wires, and need not gate them the
	// same way on each, so every wire it serves is probed.
	return runOnEachWireWithDirect(ctx, client, vars.BaseURL, "tools/list", "tools", func(session mcpSession) ([]attack.Finding, bool) {
		return e.probeSession(ctx, client, session, opts.BindingState)
	})
}

// determined is false when the wire returned no usable verdict.
func (e *ToolsUnauthExecutor) probeSession(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	state *attack.BindingState) (findings []attack.Finding, determined bool) {
	budget := defaultListInventoryBudget()
	return e.probeSessionBudget(ctx, client, session, state, &budget)
}

func (e *ToolsUnauthExecutor) probeSessionBudget(ctx context.Context, client *attack.HTTPClient, session mcpSession,
	state *attack.BindingState, budget *listInventoryBudget) (findings []attack.Finding, determined bool) {
	notApplicable := false
	defer func() {
		outcome := attack.BindingOutcome{
			Binding: session.Era.String(), Endpoint: session.Endpoint,
			Status: attack.BindingTested,
		}
		if notApplicable {
			outcome.Status = attack.BindingNotApplicable
			outcome.Reason = "server does not support tools/list on this wire"
		} else if !determined {
			outcome.Status = attack.BindingInconclusive
			outcome.Reason = "tools/list did not yield a complete verdict"
		}
		state.Record(outcome)
	}()
	// Modern lists are checked even when discovery omits the capability.
	if session.Era != EraModern && !session.ServerSupports("tools") && !session.directProof {
		notApplicable = true
		return nil, true
	}

	// Request tools/list without a bearer token.
	listResp, err := boundedListPost(ctx, client, session, 3, "tools/list", nil, nil, budget)
	verdict, listBody := classifyProbe(listResp, err, 3)
	if verdict != probeAnswered {
		return nil, listResp != nil && err == nil &&
			(listResp.StatusCode == http.StatusUnauthorized || listResp.StatusCode == http.StatusForbidden)
	}
	if !budget.addBody(len(listResp.Body)) {
		return nil, false
	}

	if errObj, ok := listBody["error"].(map[string]interface{}); ok {
		code := rpcErrorCode(errObj["code"])
		message, _ := errObj["message"].(string)
		if session.Era == EraModern && !session.ServerSupports("tools") && code == mcpMethodNotFound {
			notApplicable = true
			return nil, true
		}
		return nil, authFlavoredError(code, message)
	}
	if _, hasErr := listBody["error"]; hasErr {
		return nil, false
	}

	result, ok := listBody["result"].(map[string]interface{})
	if !ok {
		return nil, false
	}
	toolsRaw, ok := result["tools"].([]interface{})
	if !ok {
		return nil, false
	}
	taken := budget.takeItems(len(toolsRaw))
	capped := taken < len(toolsRaw)
	toolsRaw = toolsRaw[:taken]
	cursor, more, validCursor := toolsListCursor(result)
	complete := validCursor && !more && !capped
	seen := map[string]bool{}
	for page := 1; page < 10 && more && !capped; page++ {
		if seen[cursor] {
			break
		}
		seen[cursor] = true
		pageResp, pageErr := boundedListPost(ctx, client, session, 3+page, "tools/list",
			map[string]interface{}{"cursor": cursor}, nil, budget)
		pageVerdict, pageBody := classifyProbe(pageResp, pageErr, 3+page)
		if pageVerdict != probeAnswered {
			break
		}
		if !budget.addBody(len(pageResp.Body)) {
			break
		}
		if _, hasErr := pageBody["error"]; hasErr {
			break
		}
		pageResult, ok := pageBody["result"].(map[string]interface{})
		if !ok {
			break
		}
		pageTools, ok := pageResult["tools"].([]interface{})
		if !ok {
			break
		}
		taken = budget.takeItems(len(pageTools))
		toolsRaw = append(toolsRaw, pageTools[:taken]...)
		if taken < len(pageTools) {
			break
		}
		cursor, more, validCursor = toolsListCursor(pageResult)
		if !validCursor {
			break
		}
		if !more {
			complete = true
			break
		}
	}
	if len(toolsRaw) == 0 {
		return nil, complete
	}

	validTools := 0
	for _, t := range toolsRaw {
		if tm, ok := t.(map[string]interface{}); ok {
			if name, ok := tm["name"].(string); ok && strings.TrimSpace(name) != "" {
				validTools++
			}
		}
	}
	if validTools == 0 {
		return nil, false
	}
	evidence := fmt.Sprintf("HTTP %d from %s\ntools listed: %d (names omitted)", listResp.StatusCode, session.Endpoint, validTools)
	if !complete {
		evidence += "\nlisting incomplete: stopped before the final page"
	}

	findings = []attack.Finding{{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "info",
		Confidence: attack.RiskIndicator,
		Title:      fmt.Sprintf("MCP tools/list returned %d tool(s) without authentication", validTools),
		Description: fmt.Sprintf(
			"tools/list at %s returned %d tool definitions to an anonymous caller. MCP authorization "+
				"is optional, so this may be intentional. The rule does not call a tool or establish whether "+
				"any listed operation requires authentication.", session.Endpoint, validTools),
		Evidence:    evidence,
		Remediation: e.rule.Remediation,
		TargetURL:   session.Endpoint,
	}}

	return findings, complete
}

func toolsListCursor(result map[string]interface{}) (string, bool, bool) {
	next, present := result["nextCursor"]
	if !present || next == nil {
		return "", false, true
	}
	cursor, ok := next.(string)
	if !ok {
		return "", false, false
	}
	return cursor, true, true
}
