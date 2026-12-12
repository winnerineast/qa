package app

import "example.com/queue"

// OverwriteHead mutates Queue backing state through its getter.
func OverwriteHead(q *queue.Queue) {
	q.Items()[0] = "hack"
}
