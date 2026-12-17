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
		{92, meshSmallBase, 11, true}, {92, meshSmallMax, 12, true}, {64, meshSmallMax, 16, true},
		{128, meshSmallMax, 8, true}, {64, meshSmallMax, 11, false},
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
