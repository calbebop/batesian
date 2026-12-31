package a2a

const (
	listMaxBytes = 4 << 20
	listMaxItems = 1000
)

type listBudget struct {
	maxBytes, maxItems   int
	usedBytes, usedItems int
}

func defaultListBudget() listBudget {
	return listBudget{maxBytes: listMaxBytes, maxItems: listMaxItems}
}

func (b *listBudget) remainingBytes() int64 {
	return int64(b.maxBytes - b.usedBytes)
}

func (b *listBudget) addBody(size int) bool {
	if size > b.maxBytes-b.usedBytes {
		return false
	}
	b.usedBytes += size
	return true
}

func (b *listBudget) addItems(count int) bool {
	if count > b.maxItems-b.usedItems {
		return false
	}
	b.usedItems += count
	return true
}
