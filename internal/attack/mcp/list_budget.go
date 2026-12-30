package mcp

import (
	"context"

	"github.com/calbebop/batesian/internal/attack"
)

const (
	listInventoryMaxBytes = 4 << 20
	listInventoryMaxItems = 512
)

type listInventoryBudget struct {
	maxBytes, maxItems   int
	usedBytes, usedItems int
}

func defaultListInventoryBudget() listInventoryBudget {
	return listInventoryBudget{maxBytes: listInventoryMaxBytes, maxItems: listInventoryMaxItems}
}

func (b *listInventoryBudget) remainingBytes() int {
	return b.maxBytes - b.usedBytes
}

func (b *listInventoryBudget) addBody(size int) bool {
	if size > b.remainingBytes() {
		return false
	}
	b.usedBytes += size
	return true
}

func (b *listInventoryBudget) takeItems(count int) int {
	remaining := b.maxItems - b.usedItems
	if count > remaining {
		count = remaining
	}
	b.usedItems += count
	return count
}

func boundedListPost(ctx context.Context, client *attack.HTTPClient, s mcpSession,
	id int, method string, params map[string]interface{}, attach func(map[string]string), budget *listInventoryBudget) (*attack.Response, error) {
	if budget.remainingBytes() <= 0 || budget.usedItems >= budget.maxItems {
		return nil, nil
	}
	headers, body := s.request(id, method, params)
	if attach != nil {
		attach(headers)
	}
	return client.POSTLimited(ctx, s.Endpoint, headers, body, int64(budget.remainingBytes()))
}
