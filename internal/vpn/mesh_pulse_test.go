package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshAdjacentConfirmation(t *testing.T) {
	now := time.Unix(88, 0)
	for _, mode := range []string{"next", "healed", "expired", "distant", "first"} {
		t.Run(mode, func(t *testing.T) {
			l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
			l.meshQUIC.rtt.Store(48000)
			var w meshSmallWindow
			for _, seq := range []uint64{1, 3, 5} {
				if mode == "first" && seq == 3 {
					w.accept(2)
				}
				w.accept(seq)
				w.feedbackAt(l, now)
			}
			at := now
			if mode == "expired" {
				at = now.Add(time.Second)
			}
			if mode == "healed" {
				w.accept(2)
			}
			if mode == "distant" {
				w.accept(12)
			}
			d := w.confirmDelay(l, at)
			if mode != "next" {
				if d != 25*time.Millisecond {
					t.Fatal(d)
				}
				return
			}
			if d != 6*time.Millisecond || l.meshQUIC.snapshot().GapShortConfirm != 1 {
				t.Fatal(d)
			}
			w.feedbackThrough(l, at.Add(d), w.high-1)
			for _, seq := range []uint64{2, 4} {
				select {
				case p := <-l.probes:
					if binary.BigEndian.Uint64(p[1:]) != seq || binary.BigEndian.Uint64(p[9:]) != seq {
						t.Fatal(p)
					}
				default:
					t.Fatal("missing feedback")
				}
			}
		})
	}
}

func TestMeshBeforeMarkerBurst(t *testing.T) {
	for _, mode := range []string{"pair", "isolated", "legacy", "stale", "revoked", "broken", "no-loss"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(200, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(65536)
			h := newMeshHistory(m)
			h.witness = mode != "legacy"
			stream := &meshRepairTestStream{short: mode == "broken"}
			h.reliable = stream
			c := new(smallCapture)
			l := &overlayLink{conn: c, history: h, meshQUIC: m}
			var s meshSmallSender
			for i := 1; i <= 2; i++ {
				p := smallPacket("10.77.3.1", "10.77.1.1")
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "no-loss" {
				m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
				m.lastLoss.Store(now.UnixNano())
			}
			if mode == "revoked" {
				l.allow = func(p []byte) bool { return p[28] == 1 }
			}
			if mode == "stale" {
				now = now.Add(210 * time.Millisecond)
			}
			h.pending = meshGap{1, 2}
			if mode == "isolated" {
				h.pending.last = 1
			}
			h.retry(l, now)
			if mode != "pair" {
				if m.gapBurstStream.Load() != 0 || len(c.frames) != 3 || stream.buf.Len() != 0 {
					t.Fatal("unexpected reliable delivery")
				}
				if mode == "revoked" && c.frames[2][1] != 0 {
					t.Fatal("revoked packet included")
				}
				return
			}
			if m.gapBurstStream.Load() != 1 || len(c.frames) != 2 {
				t.Fatal("expected one reliable send")
			}
			var w meshSmallWindow
			delivered := 0
			readMeshRepairs(&stream.buf, func(frames [][]byte) {
				for _, f := range frames {
					group, ok := w.decode(f, 1280, nil, m)
					if !ok || len(group) != 2 || group[0][28] != 1 || group[1][28] != 2 {
						t.Fatal("bad repaired pair")
					}
					delivered += len(group)
				}
			})
			if delivered != 2 {
				t.Fatal(delivered)
			}
			for _, f := range c.frames {
				if g, _ := w.decode(f, 1280, nil, m); len(g) != 0 {
					t.Fatal("late original delivered twice")
				}
			}
		})
	}
}

func TestMeshAdjacentRecentGapBehindOldCheck(t *testing.T) {
	now := time.Unix(88, 0)
	l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
	l.meshQUIC.rtt.Store(48000)
	var w meshSmallWindow
	for _, seq := range []uint64{1, 3, 4, 5, 6, 7, 8, 10, 12} {
		w.accept(seq)
		w.feedbackAt(l, now)
	}
	if w.count != 2 || !w.singleWitness() {
		t.Fatal(w.count)
	}
	if d := w.confirmDelay(l, now); d != 6*time.Millisecond {
		t.Fatal(d)
	}
	w.accept(9)
	if d := w.confirmDelay(l, now); d != 25*time.Millisecond {
		t.Fatal(d)
	}
}
