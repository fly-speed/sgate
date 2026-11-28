package vpn

import "time"

// Charge admission for the actual legacy fragment count, instead of reserving
// two fragments for every IP. Leave all selection to the existing byte DRR.
// The first packet may exceed the remaining credit by one fragment, preserving
// progress for a two-fragment head when just one credit remains.
func (q *packetQueue) popDatagramBatch(dst [][]byte, now time.Time, stats *Stats, credits int) [][]byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prune(now, stats)
	start := len(dst)
	for len(dst) < cap(dst) && credits > 0 {
		budget := credits * fragmentPayload
		if len(dst) == start {
			budget = max(1500, budget)
		}
		p := q.popLocked(now, stats, budget, 0, false)
		if p == nil {
			break
		}
		dst = append(dst, p)
		credits -= (len(p) + fragmentPayload - 1) / fragmentPayload
	}
	if len(dst) > start {
		q.signalSpace()
	}
	return dst
}
