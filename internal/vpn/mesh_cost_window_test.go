package vpn

import (
	"testing"
	"time"
)

func TestMeshSparseStartup(t *testing.T) {
	now := time.Now()
	var w meshSparseWindow
	tick := func(n, d uint64) int { now = now.Add(5 * time.Second); return w.sample(now, n, d) }
	if tick(16, 4) != -1 || tick(16, 0) != -1 || tick(16, 2) != 480 {
		t.Fatal("sparse evidence")
	}
	if tick(64, 0) != -1 || tick(20, 4) != -1 {
		t.Fatal("dense reset")
	}
	now = now.Add(time.Minute)
	if tick(20, 4) != -1 {
		t.Fatal("stale evidence")
	}
	var q meshQuality
	q.tcp.rtt = 210 * time.Millisecond
	q.local.RTTMS = 210
	q.provenScore = 193
	q.provenUntil = now.Add(time.Second * 30)
	q.peer.Score = 315
	q.outgoing.Score = 193
	for range 3 {
		q.observe(q.warmScore(315, now), now)
	}
	if q.edgeCost() != 213 {
		t.Fatal(q.edgeCost())
	}
	q.local.QueueMS = 25
	if q.warmScore(315, now) != 315 {
		t.Fatal("queue pressure hidden")
	}
	q.local.QueueMS = 0
	if q.warmScore(315, now.Add(time.Minute)) != 315 || q.warmScore(500, now) != 500 {
		t.Fatal("stale or severe")
	}
}

func TestMeshSparseStaggeredPublish(t *testing.T) {
	now := time.Now()
	var q meshQuality

	q.local.RTTMS = 190

	for i := 1; i <= 9; i++ {
		t1 := now.Add(time.Duration(i) * 5 * time.Second)
		if i >= 6 || !q.deferInitialRise(174) {
			q.observe(174, t1)
		}
		via := 100
		if i >= 4 {
			via = 260
		}
		if q.edgeCost() > via {
			t.Fatal("premature diversion", i)
		}
	}
	if q.edgeCost() != 174 {
		t.Fatal("failed to converge")
	}
	q.changed = time.Time{}
	q.outgoing.Cost = 60
	q.peer.Degraded = true
	if q.deferInitialRise(174) {
		t.Fatal("masked failure")
	}
	q.peer.Degraded = false
	q.local.QueueMS = 25
	if q.deferInitialRise(174) {
		t.Fatal("queue pressure")
	}
}
