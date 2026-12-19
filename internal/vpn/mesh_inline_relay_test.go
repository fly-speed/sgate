package vpn

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshInlineTransit(t *testing.T) {
	for _, mode := range []string{"pass", "ttl", "mixed", "duplicate", "routing", "gap", "malformed", "queue", "expiry", "repair", "closed"} {
		t.Run(mode, func(t *testing.T) {
			s := &Server{cfg: Config{Mesh: &MeshConfig{}}}
			s.mesh = &meshNetwork{s: s}
			s.mesh.routes.Store(&meshRouteTable{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			out := &overlayLink{ctx: ctx, meshNext: "c", smallBatch: true, routing: true, queue: make(chan *overlayPacket, 4), stats: &Stats{}}
			l := &overlayLink{meshNext: "a", meshServer: s, trafficGeneration: 3, stats: &Stats{}, transitCache: new(meshHostBatch), schedule: new(meshSmallSchedule), meshQUIC: new(meshQUICMetrics)}
			p := smallPacket("10.77.1.1", "10.77.3.1")
			q := append([]byte(nil), p...)
			var w meshSmallWindow
			w.accept(1)
			seq := uint64(2)
			expiry := time.Now().Add(time.Second)
			l.transitCache.refresh(s)
			switch mode {
			case "closed":
				cancel()
			case "ttl":
				q[8] = 1
			case "mixed":
				q[19]++
			case "duplicate":
				seq = 1
			case "gap":
				seq = 3
			case "routing":
				s.mesh.routes.Store(&meshRouteTable{})
			case "malformed":
				q[2] = 255
			case "queue":
				out.queue = make(chan *overlayPacket, 2)
			case "expiry":
				expiry = time.Now().Add(-time.Second)
			case "repair":
				w.count = 1
			}
			l.transitCache.remember(meshHostPair(p), out, expiry)
			f := make([]byte, meshSmallHeader)
			f[0] = meshSmallType
			binary.BigEndian.PutUint64(f[2:], seq)
			f = append(append(f, p...), q...)
			before := w
			ok := l.tryTransit(f, 1280, &w)
			if mode != "pass" {
				if ok || w != before || len(out.queue) != 0 {
					t.Fatal("fallback must preserve whole frame")
				}
				return
			}
			if !ok || len(out.queue) != 2 || l.tryTransit(f, 1280, &w) {
				t.Fatal("unexpected delivery")
			}
			// Compare normal feedback and the inline path across two
			// turns of the replay ring, then inject a gap.
			want := before
			want.accept(seq)
			want.feedbackAt(l, time.Now())
			for n := seq + 1; n <= 516; n++ {
				if want != w {
					t.Fatalf("feedback diverged before %d", n)
				}
				for len(out.queue) > 0 {
					overlayPackets.Put(<-out.queue)
				}
				binary.BigEndian.PutUint64(f[2:], n)
				if !l.tryTransit(f, 1280, &w) {
					t.Fatalf("rejected %d", n)
				}
				want.accept(n)
				want.feedbackAt(l, time.Now())
			}
			binary.BigEndian.PutUint64(f[2:], 518)
			if l.tryTransit(f, 1280, &w) || w != want {
				t.Fatal("gap skipped")
			}
			if l.schedule.recent[meshSmallKey(p, true)%256].Load() != 0 {
				t.Fatal("relay frame polluted local reply hints")
			}
			for i := 0; i < 2; i++ {
				item := <-out.queue
				if item.data[8]+1 != p[8] || item.ingressGeneration != 3 || item.ingress != "a" {
					t.Fatal("bad hop")
				}
				overlayPackets.Put(item)
			}
		})
	}
}
func TestMeshConfirmedTail(t *testing.T) {
	l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
	var w meshSmallWindow
	w.accept(1)
	w.accept(3)
	now := time.Now()
	timer := meshGapTimer{witness: 3, confirm: now.Add(25 * time.Millisecond)}
	if !timer.observeTail(&w, l, 3, now) || timer.observeTail(&w, l, 3, now) || len(l.probes) != 1 || w.high != 3 {
		t.Fatal("wrong confirmation")
	}
	req := <-l.probes
	if binary.BigEndian.Uint64(req[1:]) != 2 || binary.BigEndian.Uint64(req[9:]) != 2 {
		t.Fatal("wrong range")
	}
}

func TestMeshMarkerConfirmsInteriorAndSuffix(t *testing.T) {
	for _, n := range []uint64{1, 64, 65, 128, 129} {
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
		var w meshSmallWindow
		w.accept(1)
		w.accept(3)
		now := time.Now()
		timer := meshGapTimer{witness: 3, confirm: now.Add(25 * time.Millisecond)}
		before := w
		ok := timer.observeTail(&w, l, 3+n, now)
		if n > 128 {
			if ok || w != before || len(l.probes) > 0 {
				t.Fatal("oversized suffix")
			}
			continue
		}
		want := [][2]uint64{{2, 2}, {4, min(3+n, 67)}}
		if n > 64 {
			want = append(want, [2]uint64{68, 3 + n})
		}
		if !ok || timer.observeTail(&w, l, 3+n, now) || w.high != 3 || w.checked != 3+n || w.count != len(want) || len(l.probes) != len(want) {
			t.Fatalf("suffix %d count %d checked %d", n, w.count, w.checked)
		}
		for _, r := range want {
			msg := <-l.probes
			if binary.BigEndian.Uint64(msg[1:]) != r[0] || binary.BigEndian.Uint64(msg[9:]) != r[1] {
				t.Fatal("incorrect ranges")
			}
		}
		for i := uint64(2); i <= 3+n; i++ {
			if w.accept(i) != (i != 3) || w.accept(i) {
				t.Fatalf("replay %d/%d", i, n)
			}
		}
	}
}

func TestMeshCombinedMarkerCapacity(t *testing.T) {
	for _, mode := range []string{"checks", "probes", "earlier", "stale"} {
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
		var w meshSmallWindow
		w.accept(1)
		w.accept(3)
		now := time.Now()
		timer := meshGapTimer{witness: 3, confirm: now.Add(25 * time.Millisecond)}
		switch mode {
		case "checks":
			w.count = len(w.checks) - 1
		case "probes":
			l.probes = make(chan []byte, 1)
		case "earlier":
			w.seen[1] = 0
		case "stale":
			timer.witness = 2
		}
		if !timer.observeTail(&w, l, 5, now) || len(l.probes) != 1 || w.checked != 0 || binary.BigEndian.Uint64((<-l.probes)[1:]) != 4 {
			t.Fatal(mode)
		}
	}
}
