package vpn

import (
	"context"
	"testing"
	"time"
)

func TestMeshSmallFrameCapacity(t *testing.T) {
	for _, wide := range []bool{false, true} {
		c := new(smallCapture)
		m := new(meshQUICMetrics)
		m.cwnd.Store(64000)
		h := &meshHistory{requests: make(chan meshGap, 1)}
		l := &overlayLink{conn: c, meshQUIC: m, history: h, wideBatch: wide}
		p := smallPacket("10.77.1.1", "10.77.2.1")
		var packets [13][]byte
		for i := range packets {
			packets[i] = p
		}
		var s meshSmallSender
		now := time.Now()
		n, err := s.send(l, packets[:], now)
		want := 11
		if wide {
			want++
		}
		if n != want || err != nil || len(c.frames[0]) > l.smallFrameLimit() {
			t.Fatal(wide, n, err)
		}
		var w meshSmallWindow
		if group, ok := w.decode(c.frames[0], 1280, nil, m); !ok || len(group) != want {
			t.Fatal("bad batch")
		}
		for i := 0; i < 2; i++ {
			if _, err := s.send(l, packets[:6], now); err != nil {
				t.Fatal(err)
			}
		}
		h.requests <- meshGap{2, 3}
		h.retry(l, now)
		group, ok := w.decode(c.frames[3], 1280, nil, m)
		if !ok || len(c.frames[3]) > l.smallFrameLimit() || wide && len(group) != 12 || !wide && len(group) != 6 {
			t.Fatal(wide, len(group))
		}
	}
}

func TestMeshCongestedSwitchTail(t *testing.T) {
	for _, mode := range []string{"recover", "expire", "deny", "cancel", "busy"} {
		t.Run(mode, func(t *testing.T) {
			c := new(smallCapture)
			m := new(meshQUICMetrics)
			m.cwnd.Store(4800)
			m.inflight.Store(4400)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l := &overlayLink{ctx: ctx, conn: c, meshQUIC: m, history: new(meshHistory), queue: make(chan *overlayPacket, 1)}
			now := time.Now()
			var s meshSmallSender
			s.streak = 3
			var r meshIdleRepair
			defer r.stop()
			var w meshSmallWindow
			for i := 0; i < 10; i++ {
				p := smallPacket("10.77.1.1", "10.77.2.1")
				if _, err := s.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
				if i < 8 {
					w.decode(c.frames[i], 1280, nil, m)
				}
			}
			r.sent(&s)
			r.wake(l, s.seq, now.Add(41*time.Millisecond))
			if r.tick == nil || len(c.frames) != 10 {
				t.Fatal("tail must wait for credit")
			}
			switch mode {
			case "deny":
				l.allow = func([]byte) bool { return false }
			case "cancel":
				cancel()
			case "busy":
				l.queue <- new(overlayPacket)
			}
			if mode != "expire" {
				m.inflight.Store(0)
			}
			ticks := 0
			for ms := 56; ms <= 160 && r.tick != nil; ms += 15 {
				ticks++
				r.wake(l, s.seq, now.Add(time.Duration(ms)*time.Millisecond))
			}
			got := 0
			for _, f := range c.frames[10:] {
				group, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("decode")
				}
				got += len(group)
			}
			t.Logf("mode=%s delivered=%d/10 checks=%d", mode, 8+got, ticks)
			if r.tick != nil || ticks > 7 || mode == "recover" && got != 2 || mode != "recover" && got != 0 {
				t.Fatal(mode, got, ticks)
			}
		})
	}
}
