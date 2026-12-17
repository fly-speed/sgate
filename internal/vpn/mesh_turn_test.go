package vpn

import (
	"testing"
	"time"
)

func TestMeshDenseBudget(t *testing.T) {
	for _, tc := range []struct {
		rtt uint64
		max time.Duration
	}{{0, 12}, {10000, 16}, {24000, 16}, {32000, 14}, {40000, 12}, {100000, 12}} {
		budget := tc.max * time.Millisecond
		for now := time.Duration(0); now < 32*time.Millisecond; now += 100 * time.Microsecond {
			if got := meshDenseDelay(tc.rtt, now); got > budget || got < budget-2*time.Millisecond {
				t.Fatalf("RTT %d: delay %s", tc.rtt, got)
			}
		}
		if meshSmallDelay(tc.rtt, true) != meshTransitDelay {
			t.Fatal("unbounded relay delay")
		}
	}
}

func TestMeshBatchGateMixed(t *testing.T) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	if cap(timer.C) != 0 {
		t.Skip("gate requires synchronous timers")
	}
	timer.Stop()
	l := &overlayLink{queue: make(chan *overlayPacket, 12), meshQUIC: &meshQUICMetrics{}}
	var g meshBatchGate
	defer g.release()
	tick := g.park(l.queue, timer, &meshSmallSender{streak: 3, last: time.Now()}, true, meshSmallBase)
	if tick == nil {
		t.Fatal("not parked")
	}
	l.queue <- new(overlayPacket)
	g.notify(l, false, false)
	if g.state.Load() != meshGateLocal {
		t.Fatal("not local")
	}
	// A long synthetic deadline makes a missed reset unambiguous.
	timer.Reset(time.Hour)
	g.due = time.Now().Add(time.Hour)
	for i := 0; i < 3; i++ {
		l.queue <- new(overlayPacket)
		g.notify(l, false, true)
	}
	if g.state.Load() != meshGateCapped || g.immediate {
		t.Fatal("relay cap missing")
	}
	select {
	case <-tick:
	case <-time.After(time.Second):
		t.Fatal("relay behind local deadline")
	}
	g.release()
	if g.state.Load() != meshGateIdle {
		t.Fatal("stale state")
	}
}

func TestMeshDenseTransitBudget(t *testing.T) {
	for _, tc := range []struct {
		rtt  uint64
		want time.Duration
	}{{0, 5}, {20000, 9}, {48000, 9}, {64000, 7}, {80000, 5}, {160000, 5}} {
		if got := meshDenseTransitDelay(tc.rtt); got != tc.want*time.Millisecond {
			t.Fatalf("rtt=%d: %v", tc.rtt, got)
		}
	}
}
