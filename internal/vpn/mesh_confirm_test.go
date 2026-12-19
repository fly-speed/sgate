package vpn

import (
	"runtime"
	"testing"
	"time"
)

func TestMeshConfirmTimeout(t *testing.T) {
	for _, tc := range []struct {
		name                string
		acks, loss, repairs uint64
		at                  int
	}{
		{"mild", 80, 4, 1, 3}, {"boundary", 76, 4, 1, 2}, {"busy-repair", 80, 4, 3, 2}, {"severe", 40, 10, 4, 2}, {"healthy", 80, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var q meshQuality
			m := new(meshQUICMetrics)
			now := time.Unix(500, 0)
			q.sampleStall(now, m)
			for i := 1; i <= 3; i++ {
				m.acked.Add(tc.acks)
				m.timeLoss.Add(tc.loss)
				m.pto.Add(3)
				m.gapRetries.Add(tc.repairs)
				if q.sampleStall(now.Add(time.Duration(i)*time.Second), m) != (tc.at == i) {
					t.Fatal(i)
				}
			}
			x := m.snapshot()
			if (tc.at == 3) != (x.AlarmDeferred == 1) || (tc.at > 0) != (x.AlarmTimeout+x.AlarmBurst == 1) {
				t.Fatal("wrong alarm counters")
			}
		})
	}
}

func TestMeshLocalSpareWake(t *testing.T) {
	var g meshBatchGate
	l := &overlayLink{meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
	l.meshQUIC.rtt.Store(52000)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	s := meshSmallSender{count: 5, size: 460, streak: 4, last: time.Now()}
	if g.park(l.queue, timer, &s, true, 1120) == nil {
		t.Fatal("park")
	}
	l.queue <- new(overlayPacket)
	if !g.notify(l, false, false) || g.due.Sub(g.first) != meshAlignedDelay(g.first.Sub(meshEpoch), 12*time.Millisecond)+4*time.Millisecond {
		t.Fatal("local deadline", g.due.Sub(g.first))
	}
	if !g.notify(l, false, true) || g.state.Load()&meshGateMask != meshGateCapped {
		t.Fatal("transit")
	}
	if !g.notify(l, true, false) || !g.immediate {
		t.Fatal("priority")
	}
}

type collectedMeshDevice struct{ Device }

func (collectedMeshDevice) meshReadBatched(time.Time) bool { return true }

func TestMeshLocalReadBudget(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	checkMeshLocalBudget(t, true)
	runtime.GOMAXPROCS(2)
	checkMeshLocalBudget(t, false)
}
func checkMeshLocalBudget(t *testing.T, single bool) {
	var g meshBatchGate
	l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
	l.meshQUIC.rtt.Store(52000)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	s := meshSmallSender{count: 5, size: 460, streak: 4, last: time.Now()}
	if g.park(l.queue, timer, &s, true, 1120) == nil {
		t.Fatal("park")
	}
	l.queue <- new(overlayPacket)
	if !g.notify(l, false, false) || g.immediate != single || (!single && g.due.Sub(g.first) != 8*time.Millisecond) {
		t.Fatal("read budget", g.due.Sub(g.first))
	}
	if !g.notify(l, true, false) || !g.immediate {
		t.Fatal("urgent traffic delayed")
	}
	g.release()
}

func TestMeshMixedDrain(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	for _, mode := range []string{"mixed", "urgent", "full", "stale", "pto"} {
		var g meshBatchGate
		l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
		l.meshQUIC.rtt.Store(78000)
		timer := time.NewTimer(time.Hour)
		s := meshSmallSender{count: 5, size: 460, streak: 4, last: time.Now()}
		g.recentTransit = s.last
		switch mode {
		case "stale":
			g.recentTransit = s.last.Add(-time.Second)
		case "pto":
			l.meshQUIC.consecutivePTO.Store(1)
		case "full":
			s.count, s.size = 11, 1012
		}
		if g.park(l.queue, timer, &s, true, 1120) == nil {
			t.Fatal("park")
		}
		l.queue <- new(overlayPacket)
		g.notify(l, mode == "urgent", false)
		if mode == "mixed" {
			if g.immediate || !g.waitRelay || g.due.Sub(g.first) != 4*time.Millisecond {
				t.Fatal("mixed deadline")
			}
			l.queue <- new(overlayPacket)
			if !g.notify(l, false, true) || !g.immediate {
				t.Fatal("relay did not flush")
			}
		} else if !g.immediate {
			t.Fatal(mode)
		}
		g.release()
		timer.Stop()
	}
}

func TestMeshTransitFirstDrain(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	for _, mode := range []string{"batched", "priorFull", "ordinary", "secondRelay", "urgent", "idle"} {
		t.Run(mode, func(t *testing.T) {
			var g meshBatchGate
			l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
			if mode == "ordinary" {
				l.meshServer.dev = nil
			}
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			defer g.release()
			s := meshSmallSender{count: 5, size: 460, streak: 4, last: time.Now()}
			if mode == "priorFull" {
				s.count, s.size = 11, 1012
			}
			tick := g.park(l.queue, timer, &s, true, 1120)
			if tick == nil {
				t.Fatal("park")
			}
			l.queue <- new(overlayPacket)
			g.notify(l, false, true)
			if g.state.Load()&meshGateMask != meshGateTransit || g.immediate {
				t.Fatal("premature release")
			}
			deadline := g.due
			if mode != "idle" {
				l.queue <- new(overlayPacket)
				g.notify(l, mode == "urgent", mode == "secondRelay")
			}
			if g.due != deadline || g.immediate != (mode == "batched" || mode == "priorFull" || mode == "urgent") {
				t.Fatal("deadline or readiness")
			}
			select {
			case <-tick:
			case <-g.ready:
			case <-time.After(time.Second):
				t.Fatal("stuck")
			}
		})
	}
}

func TestMeshMissedRelayRendezvous(t *testing.T) {
	g := meshBatchGate{procs: 1}
	l := &overlayLink{meshServer: &Server{dev: collectedMeshDevice{}}, meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
	l.meshQUIC.rtt.Store(78000)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	s := meshSmallSender{count: 5, size: 460, streak: 4, last: time.Now()}
	g.recentTransit = s.last
	for i := 0; i < 3; i++ {
		s.last = time.Now()
		if g.park(l.queue, timer, &s, true, 1120) == nil {
			t.Fatal("park")
		}
		l.queue <- new(overlayPacket)
		g.notify(l, false, false)
		if i == 1 {
			if !g.immediate {
				t.Fatal("reused stale transit")
			}
		} else {
			if !g.waitRelay {
				t.Fatal("missed fresh transit")
			}
			if i == 0 {
				<-timer.C
			} else {
				g.notify(l, false, true)
			}
		}
		g.release()
		<-l.queue
		if i == 1 {
			g.recentTransit = time.Now()
		}
	}
}

func TestMeshRelayPhase(t *testing.T) {
	m := new(meshQUICMetrics)
	m.rtt.Store(63000)
	m.cwnd.Store(10000)
	g := meshBatchGate{first: meshEpoch.Add(time.Second), relayPeriod: 16 * time.Millisecond}
	for _, tc := range []struct{ age, want time.Duration }{{3, 0}, {9, 8}, {10, 7}, {15, 4}, {20, 0}} {
		g.recentTransit = g.first.Add(-tc.age * time.Millisecond)
		if got := g.relayWait(m); got != tc.want*time.Millisecond {
			t.Fatalf("age %d: %v", tc.age, got)
		}
	}
	g.recentTransit = g.first.Add(-10 * time.Millisecond)
	m.burstDeadline.Store(int64(2 * time.Second))
	if g.relayWait(m) != 0 {
		t.Fatal("held during burst")
	}
	m.burstDeadline.Store(0)
	m.inflight.Store(9200)
	if g.relayWait(m) != 0 {
		t.Fatal("held without credit")
	}
}

func TestMeshMediumGapProgress(t *testing.T) {
	for _, progress := range []bool{false, true} {
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
		var w meshSmallWindow
		now := time.Now()
		w.trackGap(l, now, 4, 10)
		<-l.probes
		if progress {
			w.seen[4] = 4
		}
		w.feedbackAt(l, now.Add(meshRetryDelay(l)+6*time.Millisecond))
		if progress {
			if len(l.probes) != 0 {
				t.Fatal("premature retry")
			}
			w.feedbackAt(l, now.Add(meshRetryDelay(l)+36*time.Millisecond))
		}
		if len(l.probes) != 1 {
			t.Fatal("missing retry")
		}
	}
}
