package vpn

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

func TestMeshDenseRecovery(t *testing.T) {
	now := time.Unix(10, 0)
	m := new(meshQUICMetrics)
	m.lastLoss.Store(now.UnixNano())
	m.rtt.Store(60000)
	m.cwnd.Store(12000)
	m.lossACKs.Store(20)
	m.acked.Store(23)
	check := func(delay time.Duration, want bool) {
		t.Helper()
		if m.denseReady(now.Add(delay)) != want {
			t.Fatalf("delay %v want %v", delay, want)
		}
	}
	check(179*time.Millisecond, false)
	check(180*time.Millisecond, true)
	m.consecutivePTO.Store(1)
	check(200*time.Millisecond, false)
	m.consecutivePTO.Store(0)
	m.acked.Store(22)
	check(200*time.Millisecond, false)
	m.acked.Store(23)
	m.inflight.Store(7200)
	check(200*time.Millisecond, false)
	m.inflight.Store(0)
	m.previousLoss.Store(now.Add(-900 * time.Millisecond).UnixNano())
	check(time.Second, false)
	check(time.Second+1, true)
}

func TestMeshClusterWitness(t *testing.T) {
	for _, tc := range []struct {
		name     string
		arrivals []uint64
		initial  int
		want     uint64
	}{
		{"burst", []uint64{1, 4, 6}, 1, 5},
		{"behind singleton", []uint64{1, 3, 4, 7, 9}, 2, 8},
		{"behind singleton partial", []uint64{1, 3, 4, 7, 5, 9}, 2, 0},
		{"behind singleton healed", []uint64{1, 3, 4, 7, 9, 8}, 2, 0},
		{"healed in same read", []uint64{1, 4, 6, 5}, 1, 0},
		{"partial", []uint64{1, 4, 2, 6}, 1, 0},
		{"isolated", []uint64{1, 3, 4, 6}, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			c := newRecordConnection(a)
			defer c.CloseWithError(0, "test")
			l := &overlayLink{conn: c, probes: make(chan []byte, 8), meshQUIC: new(meshQUICMetrics)}
			var w meshSmallWindow
			var timer meshGapTimer
			var mu sync.Mutex
			defer timer.stop(&mu)
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			for _, n := range tc.arrivals {
				w.accept(n)
				w.feedbackAt(l, now)
			}
			if len(l.probes) != tc.initial {
				t.Fatalf("initial request count %d", len(l.probes))
			}
			for range tc.initial {
				<-l.probes
			}
			timer.start(&mu, &w, l)
			timer.start(&mu, &w, l)
			if (len(l.probes) == 1) != (tc.want != 0) || len(l.probes) > 1 {
				t.Fatalf("unexpected feedback count %d", len(l.probes))
			}
			if tc.want != 0 {
				req := <-l.probes
				if binary.BigEndian.Uint64(req[1:]) != tc.want || binary.BigEndian.Uint64(req[9:]) != tc.want || w.count != tc.initial+1 {
					t.Fatal("wrong range")
				}
			}
		})
	}
}

func TestMeshGapAfterRecovery(t *testing.T) {
	for _, mode := range []string{"near", "expired", "far", "healed", "single", "coalesced", "coalesced-healed", "coalesced-far"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			c := newRecordConnection(a)
			defer c.CloseWithError(0, "test")
			l := &overlayLink{conn: c, probes: make(chan []byte, 8), meshQUIC: new(meshQUICMetrics)}
			var w meshSmallWindow
			var timer meshGapTimer
			var mu sync.Mutex
			defer timer.stop(&mu)
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			w.accept(1)
			if mode == "single" {
				w.accept(3)
			}
			w.accept(4)
			w.feedbackAt(l, now)
			if len(l.probes) != 1 {
				t.Fatal("initial")
			}
			<-l.probes
			w.accept(2)
			w.accept(3)
			if mode != "coalesced" && mode != "coalesced-healed" && mode != "coalesced-far" {
				timer.start(&mu, &w, l)
			}
			if mode == "expired" {
				timer.recoveredUntil = now
			}
			last := uint64(6)
			if mode == "far" || mode == "coalesced-far" {
				last = 12
			}
			for n := uint64(5); n < last-1; n++ {
				w.accept(n)
				w.feedbackAt(l, now)
			}
			w.accept(last)
			w.feedbackAt(l, now)
			if mode == "healed" || mode == "coalesced-healed" {
				w.accept(last - 1)
			}
			timer.start(&mu, &w, l)
			timer.start(&mu, &w, l)
			if mode != "near" && mode != "coalesced" {
				if len(l.probes) != 0 {
					t.Fatal("unexpected request")
				}
				return
			}
			if len(l.probes) != 1 {
				t.Fatal("missing early request", w.checked, w.high)
			}
			req := <-l.probes
			if binary.BigEndian.Uint64(req[1:]) != 5 || binary.BigEndian.Uint64(req[9:]) != 5 {
				t.Fatal("wrong sequence")
			}
			w.accept(5)
			timer.start(&mu, &w, l)
			w.accept(8)
			w.feedbackAt(l, now)
			timer.start(&mu, &w, l)
			if len(l.probes) > 0 {
				t.Fatal("reused a recovery")
			}
		})
	}
}

func TestMeshSmallClassifiedQueue(t *testing.T) {
	_, from, l, packets := relayBatchFixture(t)
	l.schedule = &meshSmallSchedule{wake: make(chan struct{}, 1)}
	p := packets[0]
	if !meshSmallUDP(p) {
		t.Fatal("fixture")
	}
	for _, transit := range []bool{true, false} {
		ingress := ""
		if transit {
			ingress = from.ID
		}
		for _, dscp := range []byte{0, 40, 46} {
			p[1] = dscp << 2
			ttl := p[8]
			if !l.enqueueSmall(p, transit, ingress) {
				t.Fatal("enqueue")
			}
			got := <-l.queue
			wantTTL := ttl
			if transit {
				wantTTL--
			}
			if got.urgent != (dscp != 0) || got.transit != transit || got.ingress != ingress || got.data[8] != wantTTL || p[8] != ttl || got.redirects != 0 {
				t.Fatalf("transit %v dscp %d", transit, dscp)
			}
			overlayPackets.Put(got)
		}
	}
	p[8] = 1
	if l.enqueueSmall(p, true, from.ID) || len(l.queue) != 0 {
		t.Fatal("expired TTL forwarded")
	}
}

func TestMeshDenseBurstProgress(t *testing.T) {
	now := time.Unix(10, 0)
	m := new(meshQUICMetrics)
	m.lastLoss.Store(now.UnixNano())
	m.previousLoss.Store(now.Add(-20 * time.Millisecond).UnixNano())
	m.rtt.Store(80000)
	m.latestRTT.Store(100000)
	m.lossACKs.Store(7)
	m.acked.Store(23)
	m.cwnd.Store(12000)
	at := now.Add(480 * time.Millisecond)
	if m.denseReady(at.Add(-1)) || !m.denseReady(at) {
		t.Fatal("six RTTs")
	}
	m.inflight.Store(2400)
	if m.denseReady(at) {
		t.Fatal("tight window")
	}
	m.inflight.Store(0)
	m.acked.Store(22)
	if m.denseReady(at) {
		t.Fatal("insufficient progress")
	}
	m.acked.Store(23)
	m.latestRTT.Store(100001)
	if m.denseReady(at) {
		t.Fatal("still queued")
	}
	m.latestRTT.Store(80000)
	m.consecutivePTO.Store(1)
	if m.denseReady(at) {
		t.Fatal("PTO")
	}
	m.consecutivePTO.Store(0)
	m.previousLoss.Store(now.Add(-45 * time.Millisecond).UnixNano())
	if m.denseReady(at) {
		t.Fatal("sustained loss")
	}
}
