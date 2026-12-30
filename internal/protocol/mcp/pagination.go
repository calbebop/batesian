package mcp

import (
	"context"
	"fmt"
)

const (
	maxListBytes = 4 << 20
	maxListItems = 512
)

func (c *Client) listPages(ctx context.Context, session *Session, id int, method, field string,
	visit func([]interface{}) error) error {
	return c.listPagesBudget(ctx, session, id, method, field, maxListBytes, maxListItems, visit)
}

func (c *Client) listPagesBudget(ctx context.Context, session *Session, id int, method, field string,
	maxBytes, maxItems int, visit func([]interface{}) error) error {
	seen := make(map[string]bool)
	var cursor *string
	usedBytes, usedItems := 0, 0
	for page := 0; page < maxListPages; page++ {
		if usedBytes >= maxBytes || usedItems >= maxItems {
			return fmt.Errorf("%s inventory exceeds the %d-byte or %d-item limit", method, maxBytes, maxItems)
		}
		requestID := session.listID(id)
		params := map[string]interface{}{}
		if cursor != nil {
			params["cursor"] = *cursor
		}
		resp, err := c.postLimited(ctx, session, requestID, method, params, maxBytes-usedBytes)
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		usedBytes += len(resp)
		result, err := listResult(resp, requestID, session.Modern)
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		items, ok := result[field].([]interface{})
		if !ok {
			return fmt.Errorf("%s result has no %s array", method, field)
		}
		if len(items) > maxItems-usedItems {
			return fmt.Errorf("%s inventory exceeds the %d-item limit", method, maxItems)
		}
		usedItems += len(items)
		if err := visit(items); err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		next, present := result["nextCursor"]
		if !present || next == nil {
			return nil
		}
		token, ok := next.(string)
		if !ok {
			return fmt.Errorf("%s result has an invalid nextCursor", method)
		}
		if seen[token] {
			return fmt.Errorf("%s repeated a pagination cursor", method)
		}
		seen[token] = true
		cursor = &token
	}
	return fmt.Errorf("%s exceeded the %d-page limit", method, maxListPages)
}
