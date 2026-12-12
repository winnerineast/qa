package queue

// SummaryDTO holds public view fields with no encapsulating methods.
type SummaryDTO struct {
	Label string
	Total int
}

// Queue encapsulates item counting behind methods.
type Queue struct {
	limit int
	count int
}

// NewQueue constructs an initialized Queue inside its package constructor.
func NewQueue(limit int) *Queue {
	q := &Queue{}
	q.limit = limit
	q.count = 0
	return q
}

// Increment advances the internal counter within limit.
func (q *Queue) Increment() bool {
	if q.count >= q.limit {
		return false
	}
	q.count++
	return true
}

// Count returns a read-only scalar copy of the item count.
func (q *Queue) Count() int {
	return q.count
}
