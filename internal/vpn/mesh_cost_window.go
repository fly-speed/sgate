package vpn

import "time"

// A low-volume adjacency still carries probes and keepalives. Require
// independent loss observations before charging it for sparse samples.
type meshSparseWindow struct {
	bins [4]struct{ sent, lost uint64 }
	last time.Time
}

func (w *meshSparseWindow) sample(now time.Time, sent, lost uint64) int {
	if sent >= 64 || now.Sub(w.last) > 8*time.Second || now.Before(w.last) {
		*w = meshSparseWindow{}
	}
	if sent >= 64 {
		return -1
	}
	w.last = now
	copy(w.bins[:], w.bins[1:])
	w.bins[3].sent = sent
	w.bins[3].lost = min(lost, 64)
	var n, d, b int
	for _, v := range w.bins {
		n += int(v.sent)
		d += int(v.lost)
		if v.lost > 0 {
			b++
		}
	}
	if n < 24 || b < 2 || d < 3 || d*100 < n*4 {
		return -1
	}
	// Shrink sparse evidence toward zero. Cap the extra cost at 120 ms.
	return min(480, 10000*d/(n+32))
}

// During warm-up use the measured propagation cost of a progressing
// long-haul transfer. Do not extend a cheap default or hide a stall.
func (q *meshQuality) warmScore(score int, now time.Time) int {
	if q.tcp.rtt >= 100*time.Millisecond && q.local.QueueMS < 20 && q.local.RTTMS < 400 && now.Before(q.provenUntil) && score >= 130 && score < 400 && q.peer.Score >= 130 && q.outgoing.Score >= 130 {
		return min(score, q.provenScore+20)
	}
	return score
}

// A fresh TCP session and the same destination behind a relay publish
// independently. Allow the relay one full advertisement cycle plus
// confirmation time. Do not depend on receiving a bulk sample first.
func (q *meshQuality) deferInitialRise(score int) bool {
	return q.changed.IsZero() && q.handoverUntil.IsZero() &&
		meshEdgeCost(q.outgoing.Cost) == meshDefaultCost && q.local.QueueMS < 20 &&
		score >= 130 && score < 400 && !q.peer.Degraded && !q.outgoing.Degraded
}
