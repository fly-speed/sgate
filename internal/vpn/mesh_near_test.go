package vpn

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshGateNearDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		n                          int
		transit, dense, near, want bool
	}{
		{"almost", 10, true, true, true, true}, {"full", 12, true, false, false, true}, {"early", 10, true, true, false, false}, {"sparse", 10, true, false, true, false}, {"small", 9, true, true, true, false}, {"local", 10, false, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			l := &overlayLink{queue: make(chan *overlayPacket, 16)}
			g := meshBatchGate{timer: timer, ready: make(chan struct{}, 1), first: time.Now(), fullAt: 12, dense: tc.dense, due: time.Now().Add(time.Hour)}
			if tc.near {
				g.due = time.Now().Add(time.Millisecond / 2)
			}
			g.publish(meshGateCapped)
			for i := 0; i < tc.n; i++ {
				l.queue <- new(overlayPacket)
			}
			for i := 0; i < 2; i++ {
				if !g.notify(l, false, tc.transit) {
					t.Fatal("not handled")
				}
			}
			if g.immediate != tc.want || (len(g.ready) == 1) != tc.want {
				t.Fatal("wrong wake count")
			}
			g.release()
			if len(g.ready) != 0 {
				t.Fatal("stale wake")
			}
		})
	}
}

func TestMeshInlineAlternating(t *testing.T) {
	for _, unknown := range []bool{true, false} {
		s := &Server{cfg: Config{Mesh: &MeshConfig{}}}
		s.mesh = &meshNetwork{s: s}
		s.mesh.routes.Store(&meshRouteTable{})
		dev := &prefixDevice{limit: 3}
		l := &overlayLink{meshNext: "a", meshServer: s, stats: &Stats{}, transitCache: new(meshHostBatch), schedule: new(meshSmallSchedule), meshQUIC: new(meshQUICMetrics), inlineHost: dev, routing: true}
		out := &overlayLink{ctx: context.Background(), meshNext: "c", smallBatch: true, routing: true, queue: make(chan *overlayPacket, 4), stats: &Stats{}}
		p := smallPacket("10.77.1.1", "10.77.3.1")
		q := smallPacket("10.77.1.1", "10.77.2.1")
		l.transitCache.refresh(s)
		l.transitCache.remember(meshHostPair(p), out, time.Now().Add(time.Hour))
		l.transitCache.remember(meshHostPair(q), nil, time.Time{})
		var w meshSmallWindow
		w.accept(1)
		f := make([]byte, meshSmallHeader)
		f[0] = meshSmallType
		binary.BigEndian.PutUint64(f[2:], 2)
		for i := byte(0); i < 3; i++ {
			p[28] = i
			f = append(append(f, p...), q...)
		}
		if unknown {
			f = append(f, smallPacket("10.77.1.1", "10.77.5.1")...)
		}
		ok := l.tryTransit(f, 1280, &w)
		if unknown {
			if ok || dev.calls != 0 || len(out.queue) != 0 || w.high != 1 {
				t.Fatal("partial commit")
			}
			continue
		}
		if !ok || dev.calls != 1 || len(out.queue) != 3 || w.high != 2 {
			t.Fatal("wrong split")
		}
		for i := byte(0); i < 3; i++ {
			item := <-out.queue
			if item.data[28] != i || item.data[8]+1 != p[8] {
				t.Fatal("order or TTL")
			}
			overlayPackets.Put(item)
		}
	}
}

func TestMeshGateRelayRun(t *testing.T) {
	now := time.Now()
	batch := make([]*overlayPacket, 4)
	for i := range batch {
		batch[i] = &overlayPacket{queuedAt: now, transit: true}
	}
	run := 0
	for i := 1; i <= 3; i++ {
		run = relayRun(run, batch, true)
		if run != i {
			t.Fatal("bad streak", run)
		}
	}
	batch[2].transit = false
	if relayRun(run, batch, true) != 0 {
		t.Fatal("mixed queue")
	}
	batch[2].transit = true
	batch[1].queuedAt = now.Add(time.Millisecond)
	if relayRun(run, batch, true) != 0 || relayRun(run, batch[:3], true) != 0 {
		t.Fatal("separate bursts")
	}
	for _, tc := range []string{"relay", "small", "local", "loss", "pto", "cold"} {
		t.Run(tc, func(t *testing.T) {
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			timer.Stop()
			if cap(timer.C) != 0 {
				t.Skip("synchronous timer required")
			}
			l := &overlayLink{meshQUIC: new(meshQUICMetrics), queue: make(chan *overlayPacket, 16)}
			l.meshQUIC.rtt.Store(45000)
			s := &meshSmallSender{streak: 3, relayRun: 3, count: 5, size: 460, last: time.Now()}
			if tc == "cold" {
				s.relayRun = 2
			}
			if tc == "loss" {
				l.meshQUIC.lastLoss.Store(s.last.UnixNano())
			}
			if tc == "pto" {
				l.meshQUIC.consecutivePTO.Store(1)
			}
			var g meshBatchGate
			if g.park(l.queue, timer, s, true, meshSmallWide) == nil {
				t.Fatal("no gate")
			}
			defer g.release()
			for i, p := range batch {
				if tc != "small" || i < 3 {
					l.queue <- p
				}
			}
			g.notify(l, false, tc != "local")
			if g.immediate != (tc == "relay") {
				t.Fatal("wrong gate decision")
			}
		})
	}
}
