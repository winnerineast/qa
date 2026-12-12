package policy

import (
	"container/heap"
	"fmt"
	"slices"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type intMinHeap []int

func (h intMinHeap) Len() int           { return len(h) }
func (h intMinHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h intMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *intMinHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *intMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// OrderStack sorts stack entries topologically bottom-up so base CRs appear
// before dependent child CRs, breaking ties deterministically by CR.Number.
func OrderStack(entries []domain.StackEntry) ([]domain.StackEntry, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	byNumber := make(map[int]domain.StackEntry, len(entries))
	byHead := make(map[string][]int, len(entries))

	for _, entry := range entries {
		num := entry.CR.Number
		if _, exists := byNumber[num]; exists {
			return nil, fmt.Errorf("duplicate CR number #%d in stack", num)
		}
		byNumber[num] = entry
		head := strings.TrimSpace(entry.CR.HeadBranch)
		if head != "" {
			byHead[head] = append(byHead[head], num)
		}
	}

	children := make(map[int][]int, len(entries))
	inDegree := make(map[int]int, len(entries))
	seenEdges := make(map[[2]int]bool, len(entries))

	for _, entry := range entries {
		num := entry.CR.Number
		if _, ok := inDegree[num]; !ok {
			inDegree[num] = 0
		}

		addEdge := func(parent int) {
			edge := [2]int{parent, num}
			if seenEdges[edge] {
				return
			}
			seenEdges[edge] = true
			children[parent] = append(children[parent], num)
			inDegree[num]++
		}

		if entry.CR.ParentNumber != nil {
			parent := *entry.CR.ParentNumber
			if parent == num {
				return nil, fmt.Errorf("self-parent dependency on CR #%d", num)
			}
			if _, ok := byNumber[parent]; ok {
				addEdge(parent)
			}
			continue
		}

		base := strings.TrimSpace(entry.CR.BaseBranch)
		if base == "" {
			continue
		}
		for _, parent := range byHead[base] {
			if parent != num {
				addEdge(parent)
			}
		}
	}

	ready := &intMinHeap{}
	heap.Init(ready)
	for num, deg := range inDegree {
		if deg == 0 {
			heap.Push(ready, num)
		}
	}

	ordered := make([]domain.StackEntry, 0, len(entries))
	for ready.Len() > 0 {
		u := heap.Pop(ready).(int)
		ordered = append(ordered, byNumber[u])
		for _, v := range children[u] {
			inDegree[v]--
			if inDegree[v] == 0 {
				heap.Push(ready, v)
			}
		}
	}

	if len(ordered) != len(entries) {
		var remaining []int
		for num, deg := range inDegree {
			if deg > 0 {
				remaining = append(remaining, num)
			}
		}
		slices.Sort(remaining)
		return nil, fmt.Errorf("dependency cycle detected among CRs %v", remaining)
	}

	return ordered, nil
}

// SliceStackToCeiling orders entries bottom-up and truncates the stack at ceiling inclusive.
func SliceStackToCeiling(entries []domain.StackEntry, ceiling int) ([]domain.StackEntry, error) {
	ordered, err := OrderStack(entries)
	if err != nil {
		ordered = entries
	}
	for i, entry := range ordered {
		if entry.CR.Number == ceiling {
			return ordered[:i+1], nil
		}
	}
	return nil, fmt.Errorf("ceiling CR #%d not found in open stack", ceiling)
}
