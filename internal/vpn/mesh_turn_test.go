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
	if g.state.Load()&meshGateMask != meshGateLocal {
		t.Fatal("not local")
	}
	// A long synthetic deadline makes a missed reset unambiguous.
	timer.Reset(time.Hour)
	g.due = time.Now().Add(time.Hour)
	for i := 0; i < 3; i++ {
		l.queue <- new(overlayPacket)
		g.notify(l, false, true)
	}
	if g.state.Load()&meshGateMask != meshGateCapped || g.immediate {
		t.Fatal("relay cap missing")
	}
	select {
	case <-tick:
	case <-time.After(time.Second):
		t.Fatal("relay behind local deadline")
	}
	g.release()
	if g.state.Load()&meshGateMask != meshGateIdle {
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

func TestMeshSharedGrid(t *testing.T) {
	for i := 0; i < 3; i++ {
		budget := time.Duration(12+i) * time.Millisecond
		start := 16*time.Millisecond - budget + 500*time.Microsecond
		if got := start + meshAlignedDelay(start, budget); got != 16*time.Millisecond {
			t.Fatal(got)
		}
	}
}

func TestMeshLocalEarlyRelease(t *testing.T) {
	for _, tc := range []struct {
		n, limit    int
		left        time.Duration
		dense, want bool
	}{
		{10, 11, time.Millisecond, true, true}, {9, 11, time.Millisecond, true, false},
		{10, 11, time.Hour, true, false}, {10, 11, time.Millisecond, false, false}, {3, 4, time.Millisecond, true, false},
	} {
		timer := time.NewTimer(time.Hour)
		l := &overlayLink{queue: make(chan *overlayPacket, 12)}
		for i := 0; i < tc.n; i++ {
			l.queue <- new(overlayPacket)
		}
		g := meshBatchGate{timer: timer, ready: make(chan struct{}, 1), first: time.Now(), due: time.Now().Add(tc.left), fullAt: tc.limit, dense: tc.dense}
		g.publish(meshGateLocal)
		if !g.notify(l, false, false) || g.immediate != tc.want {
			t.Fatalf("case %+v immediate=%v", tc, g.immediate)
		}
		g.release()
		timer.Stop()
	}
}
