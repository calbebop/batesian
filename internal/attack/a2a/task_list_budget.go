package a2a

const (
	taskListMaxBytes = 4 << 20
	taskListMaxItems = 1000
)

type taskListBudget struct {
	maxBytes, maxItems   int
	usedBytes, usedItems int
}

func defaultTaskListBudget() taskListBudget {
	return taskListBudget{maxBytes: taskListMaxBytes, maxItems: taskListMaxItems}
}

func (b *taskListBudget) remainingBytes() int64 {
	return int64(b.maxBytes - b.usedBytes)
}

func (b *taskListBudget) addBody(size int) bool {
	if size > b.maxBytes-b.usedBytes {
		return false
	}
	b.usedBytes += size
	return true
}

func (b *taskListBudget) addItems(count int) bool {
	if count > b.maxItems-b.usedItems {
		return false
	}
	b.usedItems += count
	return true
}
