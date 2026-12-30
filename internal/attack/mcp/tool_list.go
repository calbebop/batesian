package mcp

import (
	"context"
	"encoding/json"

	"github.com/calbebop/batesian/internal/attack"
)

const toolListPageCap = 10

// listToolPages returns only complete, correlated listings.
func listToolPages(ctx context.Context, client *attack.HTTPClient, s mcpSession, startID int) ([]json.RawMessage, bool) {
	return listToolPagesWith(ctx, client, s, startID, nil)
}

func listToolPagesWith(ctx context.Context, client *attack.HTTPClient, s mcpSession, startID int,
	attach func(map[string]string)) ([]json.RawMessage, bool) {
	budget := defaultListInventoryBudget()
	tools, complete := listToolPagesBudgetWith(ctx, client, s, startID, attach, &budget)
	if !complete {
		return nil, false
	}
	return tools, true
}

func listToolPagesBudgetWith(ctx context.Context, client *attack.HTTPClient, s mcpSession, startID int,
	attach func(map[string]string), budget *listInventoryBudget) ([]json.RawMessage, bool) {
	tools := make([]json.RawMessage, 0)
	seen := map[string]bool{}
	var params map[string]interface{}
	for page := 0; page < toolListPageCap; page++ {
		id := startID + page
		resp, err := boundedListPost(ctx, client, s, id, "tools/list", params, attach, budget)
		if verdict, _ := classifyProbe(resp, err, id); verdict != probeAnswered {
			return tools, false
		}
		if !budget.addBody(len(resp.Body)) {
			return tools, false
		}
		var body struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  *struct {
				ResultType string             `json:"resultType"`
				Tools      *[]json.RawMessage `json:"tools"`
				NextCursor json.RawMessage    `json:"nextCursor"`
			} `json:"result"`
			Error json.RawMessage `json:"error"`
		}
		var responseID int
		if json.Unmarshal(resp.Body, &body) != nil || body.JSONRPC != "2.0" ||
			json.Unmarshal(body.ID, &responseID) != nil || responseID != id ||
			body.Result == nil || body.Result.Tools == nil || len(body.Error) != 0 ||
			(s.Era == EraModern && body.Result.ResultType != "complete") {
			return tools, false
		}
		more := len(body.Result.NextCursor) > 0 && string(body.Result.NextCursor) != "null"
		var cursor string
		if more && (json.Unmarshal(body.Result.NextCursor, &cursor) != nil || seen[cursor]) {
			return tools, false
		}
		taken := budget.takeItems(len(*body.Result.Tools))
		tools = append(tools, (*body.Result.Tools)[:taken]...)
		if taken < len(*body.Result.Tools) {
			return tools, false
		}
		if !more {
			return tools, true
		}
		seen[cursor] = true
		params = map[string]interface{}{"cursor": cursor}
	}
	return tools, false
}
