package app

import "example.com/queue"

// ReadSnapshot reads only scalar queue state and populates a plain DTO.
func ReadSnapshot(q *queue.Queue, dto *queue.SummaryDTO) int {
	dto.Total++
	return q.Count()
}
