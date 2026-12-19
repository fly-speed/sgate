package vpn

import (
	"sync"
	"testing"
	"time"
)

func TestMeshBatchGate(t *testing.T) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	if cap(timer.C) != 0 {
		t.Skip("async timer channel disables gate")
	}
	defer timer.Stop()
	l := &overlayLink{queue: make(chan *overlayPacket, 32), meshQUIC: new(meshQUICMetrics)}
	var g meshBatchGate
	defer g.release()
	s := meshSmallSender{streak: 3}
	for _, mode := range []string{"deadline", "urgent", "full", "sparse"} {
		s.last = time.Now()
		if mode == "sparse" {
			s.last = s.last.Add(-time.Second)
		}
		tick := g.park(l.queue, timer, &s, false, meshSmallBase)
		if tick == nil {
			t.Fatal("not parked")
		}
		g.notify(l, true, false)
		if !g.first.IsZero() {
			t.Fatal("empty queue wake")
		}
		l.queue <- new(overlayPacket)
		g.notify(l, false, false)
		first := g.first
		for i := 1; i < 11 && (mode == "full" || i < 2); i++ {
			l.queue <- new(overlayPacket)
			g.notify(l, mode == "urgent", false)
		}
		if first != g.first || g.immediate != (mode != "deadline") {
			t.Fatal(mode)
		}
		select {
		case <-tick:
		case <-g.ready:
		case <-time.After(time.Second):
			t.Fatal("lost notification", mode)
		}
		if !g.release().Equal(first) {
			t.Fatal("first arrival lost")
		}
		if g.park(l.queue, timer, &s, false, meshSmallBase) != nil {
			t.Fatal("parked with backlog")
		}
		for len(l.queue) > 0 {
			<-l.queue
		}
	}
}

func TestMeshBatchGateConcurrent(t *testing.T) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	l := &overlayLink{queue: make(chan *overlayPacket, 32), meshQUIC: new(meshQUICMetrics)}
	var g meshBatchGate
	defer g.release()
	var wg sync.WaitGroup
	for i := 0; i < 300; i++ {
		wg.Add(2)
		for j := 0; j < 2; j++ {
			go func() { defer wg.Done(); l.queue <- new(overlayPacket); g.notify(l, true, false) }()
		}
		tick := g.park(l.queue, timer, &meshSmallSender{streak: 3, last: time.Now()}, false, meshSmallBase)
		wg.Wait()
		if tick != nil {
			select {
			case <-tick:
			case <-g.ready:
			case <-time.After(time.Second):
				t.Fatal("missed handoff")
			}
			g.release()
		}
		<-l.queue
		<-l.queue
	}
}

func TestMeshGatePayloadBudget(t *testing.T) {
	for _, tc := range []struct {
		size, limit, want int
		dense             bool
	}{
		{92, meshSmallBase, 11, true}, {92, meshSmallWide, 12, true}, {92, meshSmallMax, 14, true}, {64, meshSmallMax, 16, true},
		{128, meshSmallWide, 8, true}, {64, meshSmallMax, 11, false},
	} {
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		if cap(timer.C) != 0 {
			t.Skip("async timer channel disables gate")
		}
		l := &overlayLink{queue: make(chan *overlayPacket, 32), meshQUIC: new(meshQUICMetrics)}
		var g meshBatchGate
		s := meshSmallSender{streak: 3, last: time.Now(), count: 4, size: 4 * tc.size}
		if g.park(l.queue, timer, &s, tc.dense, tc.limit) == nil {
			t.Fatal("not parked")
		}
		for n := 1; n <= tc.want; n++ {
			l.queue <- new(overlayPacket)
			g.notify(l, false, true)
			if g.immediate != (n == tc.want) {
				t.Fatalf("budget %+v, wake at %d", tc, n)
			}
		}
		g.release()
		timer.Stop()
	}
}

func TestMeshLongBatchGuard(t *testing.T) {
	now := time.Now()
	m := new(meshQUICMetrics)
	m.cwnd.Store(4800)
	if meshLongBatch(m, 80000, now) {
		t.Fatal("no ACK")
	}
	m.acked.Store(1)
	for _, rtt := range []uint64{0, 70000, 120001} {
		if meshLongBatch(m, rtt, now) {
			t.Fatal("outside budget", rtt)
		}
	}
	if !meshLongBatch(m, 80000, now) {
		t.Fatal("healthy path")
	}
	m.consecutivePTO.Store(1)
	if meshLongBatch(m, 80000, now) {
		t.Fatal("PTO")
	}
	m.consecutivePTO.Store(0)
	m.inflight.Store(3600)
	if meshLongBatch(m, 80000, now) {
		t.Fatal("insufficient credit")
	}
	m.inflight.Store(0)
	m.lastLoss.Store(now.UnixNano())
	if meshLongBatch(m, 80000, now.Add(time.Second)) || !meshLongBatch(m, 80000, now.Add(2*time.Second)) {
		t.Fatal("recovery boundary")
	}
}

func TestMeshRecoveryDrainBudget(t *testing.T) {
	for _, mode := range []string{"ready", "short", "timer", "transit", "multiple", "pto", "no-ack", "one-mtu", "fresh", "stale", "no-rtt"} {
		t.Run(mode, func(t *testing.T) {
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			m := new(meshQUICMetrics)
			m.rtt.Store(50000)
			m.lastLoss.Store(time.Now().Add(-100 * time.Millisecond).UnixNano())
			m.cwnd.Store(6000)
			m.inflight.Store(3100)
			m.lossACKs.Store(99)
			m.acked.Store(100)
			l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: m, queue: make(chan *overlayPacket, 16)}
			g := meshBatchGate{procs: 1}
			n := 5
			switch mode {
			case "short":
				n--
			case "timer":
				l.meshServer = nil
			case "multiple":
				g.procs = 2
			case "pto":
				m.consecutivePTO.Store(1)
			case "no-ack":
				m.acked.Store(99)
			case "one-mtu":
				m.inflight.Store(3600)
			case "fresh":
				m.lastLoss.Store(time.Now().Add(time.Second).UnixNano())
			case "stale":
				m.lastLoss.Store(time.Now().Add(-2 * time.Second).UnixNano())
			case "no-rtt":
				m.rtt.Store(0)
			}
			if g.park(l.queue, timer, &meshSmallSender{streak: 4, last: time.Now()}, false, 1120) == nil {
				t.Fatal("park")
			}
			defer g.release()
			for range n {
				l.queue <- new(overlayPacket)
			}
			if !g.notify(l, false, mode == "transit") || g.immediate != (mode == "ready") || g.fullAt != 11 {
				t.Fatalf("unexpected release %v, limit %v", g.immediate, g.fullAt)
			}
			if !g.immediate && !g.due.After(g.first) {
				t.Fatal("lost timer")
			}
		})
	}
}

func TestMeshFreshDrainRelayTurn(t *testing.T) {
	for _, tc := range []struct {
		packets, procs int
		age            time.Duration
		fast           bool
	}{
		{6, 1, time.Millisecond, true}, {5, 1, time.Millisecond, false}, {6, 2, time.Millisecond, false}, {6, 1, 10 * time.Millisecond, false},
	} {
		timer := time.NewTimer(time.Hour)
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
		g := meshBatchGate{procs: tc.procs}
		s := meshSmallSender{count: 5, size: 460, streak: 4, last: time.Now()}
		if g.park(l.queue, timer, &s, true, 1120) == nil {
			t.Fatal("park")
		}
		for range tc.packets {
			l.queue <- new(overlayPacket)
		}
		g.localDrain = time.Now().Add(-tc.age)
		g.notify(l, false, true)
		if g.immediate != tc.fast || tc.fast && (!g.localDrain.IsZero() || !g.due.IsZero()) {
			t.Fatal(tc, g.immediate)
		}
		g.release()
		timer.Stop()
	}
}

func TestMeshMixedTransitPrediction(t *testing.T) {
	var g meshBatchGate
	at := meshEpoch.Add(time.Second)
	g.noteLocalDrain(at)
	g.first = at.Add(time.Millisecond)
	if g.missLocalDrain(nil, 90000) {
		t.Fatal("one sample")
	}
	g.noteLocalDrain(at.Add(15 * time.Millisecond))
	g.first = at.Add(21 * time.Millisecond)
	if !g.missLocalDrain(nil, 90000) || g.missLocalDrain(nil, 30000) || g.missLocalDrain(nil, 0) {
		t.Fatal("transit estimate")
	}
	g.spare = true
	if g.missLocalDrain(nil, 90000) {
		t.Fatal("spare stretch")
	}
	g.noteLocalDrain(at.Add(time.Second))
	g.first = at.Add(time.Second)
	if g.missLocalDrain(nil, 90000) {
		t.Fatal("stale sample")
	}
	m := new(meshQUICMetrics)
	m.cwnd.Store(4000)
	m.inflight.Store(3000)
	if g.relayWait(m) != 0 {
		t.Fatal("speculative delay without credit")
	}
	m.inflight.Store(0)
	m.burstDeadline.Store(int64(3 * time.Second))
	if g.relayWait(m) != 0 {
		t.Fatal("speculative delay during burst")
	}
}

func TestMeshMixedNearTransit(t *testing.T) {
	now := time.Now()
	g := meshBatchGate{first: now, fullAt: 10, recentTransit: now.Add(-12 * time.Millisecond), relayPeriod: 15 * time.Millisecond}
	if !g.nearTransit(4, 75000) || g.nearTransit(5, 75000) || g.nearTransit(1, 75000) || g.nearTransit(4, 0) {
		t.Fatal("invalid headroom")
	}
	g.fullAt = 9
	if g.nearTransit(4, 75000) {
		t.Fatal("insufficient space")
	}
	for _, period := range []time.Duration{0, 11, 16, 25} {
		g.relayPeriod = period * time.Millisecond
		if g.nearTransit(2, 75000) {
			t.Fatalf("unexpected wait at %d ms", period)
		}
	}
}

func TestMeshMixedAfterTimeout(t *testing.T) {
	m := new(meshQUICMetrics)
	m.rtt.Store(65000)
	m.cwnd.Store(12000)
	at := meshEpoch.Add(time.Second)
	g := meshBatchGate{timer: time.NewTimer(time.Hour), waitRelay: true}
	defer g.timer.Stop()
	g.noteTransit(at)
	g.release()
	if !g.recentTransit.IsZero() {
		t.Fatal("stale arrival still eligible")
	}
	g.noteTransit(at.Add(17 * time.Millisecond))
	g.first = at.Add(19 * time.Millisecond)
	if g.relayWait(m) != 0 {
		t.Fatal("blind timer despite measured interval")
	}
	g.first = at.Add(28 * time.Millisecond)
	if g.relayWait(m) != 7*time.Millisecond {
		t.Fatal("lost fresh interval")
	}
}

func TestMeshRelayMissIrregular(t *testing.T) {
	m := new(meshQUICMetrics)
	m.rtt.Store(63000)
	m.cwnd.Store(12000)
	at := meshEpoch.Add(time.Second)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	g := meshBatchGate{timer: timer, waitRelay: true}
	g.noteTransit(at)
	g.release()
	g.noteTransit(at.Add(32 * time.Millisecond))
	g.first = at.Add(35 * time.Millisecond)
	if g.relayWait(m) != 0 {
		t.Fatal("blind wait after missed batch")
	}
	g.noteTransit(at.Add(47 * time.Millisecond))
	g.first = at.Add(57 * time.Millisecond)
	if g.relayWait(m) != 6*time.Millisecond {
		t.Fatal("regular cadence did not recover")
	}
	g.noteTransit(at.Add(time.Second))
	g.first = at.Add(time.Second + time.Millisecond)
	if g.relayWait(m) != 4*time.Millisecond {
		t.Fatal("new flow inherited prior miss")
	}
}

func TestMeshBatchGateTransitBudget(t *testing.T) {
	for _, limit := range []time.Duration{0, time.Second, 3 * time.Second} {
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		l := &overlayLink{queue: make(chan *overlayPacket, 4), meshQUIC: new(meshQUICMetrics)}
		var g meshBatchGate
		if g.park(l.queue, timer, &meshSmallSender{streak: 3}, false, meshSmallBase) == nil {
			t.Skip("async timer channel disables gate")
		}
		g.first = time.Now()
		original := g.first.Add(2 * time.Second)
		g.due, g.transitLimit = original, limit
		g.publish(meshGateLocal)
		l.queue <- new(overlayPacket)
		g.notify(l, false, true)
		timer.Stop()
		if g.immediate != (limit == 0) || (len(g.ready) == 1) != g.immediate {
			t.Fatalf("budget %s, immediate %v, notifications %d", limit, g.immediate, len(g.ready))
		}
		want := original
		if d := g.recentTransit.Add(limit); limit > 0 && d.Before(original) {
			want = d
		}
		if g.due != want {
			t.Fatalf("incorrect relay deadline for %s", limit)
		}
		g.release()
	}
}

func TestMeshFlushRetired(t *testing.T) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	s := new(meshSmallSchedule)
	s.gate.timer = timer
	s.gate.ready = make(chan struct{}, 1)
	s.gate.publish(meshGateCapped)
	l := &overlayLink{schedule: s}
	l.notifyRetirement()
	if len(s.gate.ready) != 0 {
		t.Fatal("unarmed writer")
	}
	s.gate.due = time.Now().Add(time.Hour)
	l.notifyRetirement()
	l.notifyRetirement()
	if len(s.gate.ready) != 1 {
		t.Fatal("held suffix missed retirement")
	}
	s.gate.release()
	if len(s.gate.ready) != 0 {
		t.Fatal("stale wake")
	}
}

func TestMeshJustDrained(t *testing.T) {
	l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics)}
	l.meshQUIC.cwnd.Store(2400)
	now := time.Now()
	g := meshBatchGate{first: now, localDrain: now.Add(-time.Millisecond), localPeriod: 15 * time.Millisecond}
	if !g.justDrained(l, 3) || g.justDrained(l, 2) {
		t.Fatal("short burst bounds")
	}
	l.meshQUIC.inflight.Store(1200)
	if g.justDrained(l, 3) {
		t.Fatal("no repair credit")
	}
	l.meshQUIC.inflight.Store(0)
	g.localPeriod = 0
	if g.justDrained(l, 4) {
		t.Fatal("missing period")
	}
	g.localPeriod = 18 * time.Millisecond
	g.localDrain = now.Add(-4 * time.Millisecond)
	if g.justDrained(l, 5) {
		t.Fatal("stale drain")
	}
	g.localDrain = now
	l.meshServer = nil
	if g.justDrained(l, 4) || !g.justDrained(l, 6) {
		t.Fatal("device not batching")
	}
}

func TestMeshMixedTransitSlack(t *testing.T) {
	l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics)}
	l.meshQUIC.cwnd.Store(2400)
	now := time.Now()
	g := meshBatchGate{first: now, localDrain: now.Add(-5 * time.Millisecond), localPeriod: 20 * time.Millisecond}
	if !g.missLocalDrain(l, 90000) || g.missLocalDrain(nil, 90000) {
		t.Fatal("require reader evidence")
	}
	l.meshQUIC.inflight.Store(1200)
	if g.missLocalDrain(l, 90000) {
		t.Fatal("missing credit")
	}
	l.meshQUIC.inflight.Store(0)
	g.spare = true
	g.localDrain = now.Add(-8 * time.Millisecond)
	if g.missLocalDrain(l, 90000) {
		t.Fatal("oversleep affected prediction")
	}
	g.localPeriod = 21*time.Millisecond + 1
	g.localDrain = now
	if g.missLocalDrain(l, 90000) {
		t.Fatal("stale period")
	}
}

func TestMeshDrainSampleAfterImmediateRelay(t *testing.T) {
	l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics)}
	l.meshQUIC.cwnd.Store(4800)
	now := time.Now()
	var g meshBatchGate
	g.noteLocalDrain(now)
	g.noteLocalDrain(now.Add(18 * time.Millisecond))
	g.first = now.Add(20 * time.Millisecond)
	if !g.missLocalDrain(l, 90000) {
		t.Fatal("expected early relay")
	}
	g.localDrain = time.Time{}
	if g.missLocalDrain(l, 90000) || g.justDrained(l, 6) {
		t.Fatal("reused consumed sample")
	}
	g.noteLocalDrain(now.Add(36 * time.Millisecond))
	g.first = now.Add(38 * time.Millisecond)
	if g.localPeriod != 18*time.Millisecond || !g.missLocalDrain(l, 90000) {
		t.Fatal("lost cadence after early relay")
	}
	g.noteLocalDrain(now.Add(80 * time.Millisecond))
	g.first = now.Add(81 * time.Millisecond)
	if g.missLocalDrain(l, 90000) {
		t.Fatal("accepted stale interval")
	}
}

func TestMeshMixedTransitSplit(t *testing.T) {
	m := new(meshQUICMetrics)
	m.cwnd.Store(12000)
	m.rtt.Store(60000)
	at := meshEpoch.Add(time.Second)
	var g meshBatchGate
	for _, ms := range []int{0, 18, 19, 21} {
		tm := at.Add(time.Duration(ms) * time.Millisecond)
		g.noteTransit(tm)
		if g.recentTransit != tm {
			t.Fatal("stale transit deadline")
		}
	}
	g.first = at.Add(22 * time.Millisecond)
	if g.relayWait(m) != 0 {
		t.Fatal("would start blind timer after split")
	}
	g.first = at.Add(30 * time.Millisecond)
	if g.relayWait(m) != 7*time.Millisecond {
		t.Fatal("predicted from tail instead of head")
	}
	g.noteTransit(at.Add(36 * time.Millisecond))
	if g.relayPeriod != 18*time.Millisecond {
		t.Fatal("drifting cadence")
	}
	g.missedRelay = true
	g.noteTransit(at.Add(37 * time.Millisecond))
	g.first = at.Add(38 * time.Millisecond)
	if g.relayWait(m) != 0 {
		t.Fatal("reused missed interval")
	}
}
