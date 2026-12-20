package vpn

import (
	"context"
	"testing"
	"time"
)

func TestMeshDownloadColdTiming(t *testing.T) {
	p := defaultMeshPreferencePolicy
	f := p.coldTCP()
	if f.settle > 2*time.Second || f.backoff > 2*time.Second || f.successGap > time.Second || f.successes != p.successes || f.cooldown != p.cooldown || p != defaultMeshPreferencePolicy {
		t.Fatal(f)
	}
}
func TestMeshDownloadAdmission(t *testing.T) {
	l := &overlayLink{wire: "tcp", ctx: context.Background(), meshServer: &Server{}, stats: new(Stats), queue: make(chan *overlayPacket, queueSize+meshSmallReserve), bulkReady: make(chan struct{}, 1)}
	p := ipPacket("10.77.1.1", "10.77.5.1", 1200)
	p[9] = 6
	for range queueSize {
		l.send(p)
	}
	defer func() {
		for len(l.queue) > 0 {
			overlayPackets.Put(<-l.queue)
		}
	}()
	l.bulkReady <- struct{}{}
	l.send(p)
	if l.stats.drops.Load() != 1 || len(l.queue) != queueSize || l.bulkWaiting.Load() {
		t.Fatal("stall consumed reserve")
	}
	l.send(p[:64])
	if len(l.queue) != queueSize+1 {
		t.Fatal("small packet blocked")
	}
	l.bulkRetry.Store(0)
	done := make(chan struct{})
	close(done)
	if l.waitBulkSpace(done) {
		t.Fatal("canceled admission")
	}
	overlayPackets.Put(<-l.queue)
	overlayPackets.Put(<-l.queue)
	if !l.waitBulkSpace(nil) {
		t.Fatal("space ignored")
	}
}

func TestMeshDownloadSpikeGuard(t *testing.T) {
	now := time.Now()
	var q meshQuality
	q.tcp.rtt = 200 * time.Millisecond
	q.local.RTTMS = 200
	q.outgoing.Cost = 200
	tick := func(score int) {
		now = now.Add(5 * time.Second)
		q.stall.tcpReply = now.Add(-time.Second)
		if q.deferTCPSpike(score, now) {
			q.streak = 0
			return
		}
		q.observe(score, now)
	}
	for _, v := range []int{545, 545, 545, 200, 545, 545, 545, 545} {
		tick(v)
		if q.edgeCost() != 200 {
			t.Fatal("premature detour", q.edgeCost())
		}
	}
	tick(545)
	if q.edgeCost() != 545 {
		t.Fatal("sustained degradation masked")
	}
	q.outgoing.Cost = 200
	q.peer.Degraded = true
	if q.deferTCPSpike(545, now) || q.edgeCost() != meshMaxCost {
		t.Fatal("alarm masked")
	}
	q.peer.Degraded = false
	if q.deferTCPSpike(545, now.Add(10*time.Second)) {
		t.Fatal("stale probe")
	}
}

func TestMeshDownloadWANBurst(t *testing.T) {
	const extra = 2 * queueSize
	l := &overlayLink{wire: "tcp", ctx: context.Background(), meshServer: &Server{}, stats: new(Stats), bulkExtra: extra, queue: make(chan *overlayPacket, queueSize+extra+meshSmallReserve)}
	defer func() {
		for len(l.queue) > 0 {
			overlayPackets.Put(<-l.queue)
		}
	}()
	p := ipPacket("10.77.5.1", "10.77.1.1", 1200)
	p[9] = 6
	for range queueSize + extra + 1 {
		l.send(p)
	}
	if len(l.queue) != queueSize+extra || l.stats.drops.Load() != 1 {
		t.Fatal("WAN cap", len(l.queue))
	}
	l.send(p[:64])
	if len(l.queue) != queueSize+extra+1 {
		t.Fatal("ACK starved")
	}
}

func TestMeshDownloadQUICWarmup(t *testing.T) {
	now := time.Now()
	l := &overlayLink{wire: "quic", adaptive: true, started: now, meshQUIC: new(meshQUICMetrics)}
	l.meshQUIC.rtt.Store(230000)
	q := &l.quality
	q.peer.Score = 265
	for i := 1; i <= 8; i++ {
		at := now.Add(time.Duration(i) * 5 * time.Second)
		q.received = at
		l.measureQuality(at, true)
		if i < 8 && q.edgeCost() != meshDefaultCost {
			t.Fatal("early detour", q.edgeCost())
		}
	}
	if q.edgeCost() != 265 {
		t.Fatal("cost frozen", q.edgeCost())
	}
}

func TestMeshDownloadCommonCredit(t *testing.T) {
	now := time.Now()
	q := meshQuality{local: MeshQualitySnapshot{RTTMS: 235}, received: now, peer: meshMetric{Score: 265}}
	q.tcp.rtt = 235 * time.Millisecond
	q.stall.tcpReply = now
	if q.responsiveTCPScore(265, now) != 245 || q.responsiveTCPScore(215, now) != 215 || q.responsiveTCPScore(407, now) != 407 || q.responsiveTCPScore(265, now.Add(7*time.Second)) != 265 {
		t.Fatal("bad credit")
	}
	q.local.LossBP = 240
	if q.responsiveTCPScore(265, now) != 265 {
		t.Fatal("discounted loss")
	}
}

func TestMeshBulkLossBudget(t *testing.T) {
	l := &overlayLink{bulkExtra: meshWANBurst - queueSize}
	if l.bulkLimit() != 384 {
		t.Fatal("missing data socket")
	}
	r := new(recordConnection)
	l.bulk.Store(r)
	if l.bulkLimit() != meshWANBurst {
		t.Fatal("clean path")
	}
	r.bulkLossy.Store(true)
	if l.bulkLimit() != meshWANBurst {
		t.Fatal("lossy path")
	}
	prev := meshSample{at: time.Now(), bytes: 4096}
	for _, c := range []struct{ rate, want int }{{120, 256}, {900, 384}, {8000, 384}} {
		s := meshSample{at: prev.at.Add(5 * time.Second), rtt: 200 * time.Millisecond, bytes: prev.bytes + uint64(c.rate*5120)}
		if n := meshBulkBudget(true, true, prev, s); n != c.want*1024 {
			t.Fatal(c, n)
		}
		if meshBulkBudget(false, false, prev, s) != meshBulkLow {
			t.Fatal("clean budget")
		}
	}
}
