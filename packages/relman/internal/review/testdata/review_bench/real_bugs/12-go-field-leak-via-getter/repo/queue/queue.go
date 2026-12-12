package queue

// Queue stores pending items bounded by limit.
type Queue struct {
	limit int
	items []string
}

// Push appends an item when capacity permits.
func (q *Queue) Push(item string) bool {
	if len(q.items) >= q.limit {
		return false
	}
	q.items = append(q.items, item)
	return true
}

// Items exposes the underlying backing slice directly.
func (q *Queue) Items() []string {
	return q.items
}
