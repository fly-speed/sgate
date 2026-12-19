package vpn

import (
	"testing"
	"time"
)

func TestMeshTailWitness(t *testing.T) {
	for _, mode := range []string{"lost", "legacy", "healthy", "revoked", "late"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			c := new(smallCapture)
			st := new(meshRepairTestStream)
			h := &meshHistory{witness: mode != "legacy", reliable: st, requests: make(chan meshGap, 4)}
			l := &overlayLink{history: h, conn: c, probes: make(chan []byte, 4), meshQUIC: new(meshQUICMetrics)}
			l.meshQUIC.cwnd.Store(65536)
			var w meshSmallWindow
			var s meshSmallSender
			var got int
			read := func(b []byte) {
				pkts, ok := w.decode(b, 1280, nil, l.meshQUIC)
				if !ok {
					t.Fatal("decode")
				}
				got += len(pkts)
			}
			for i := 0; i < 8; i++ {
				if _, err := s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
					t.Fatal(err)
				}
				if i < 2 {
					read(c.frames[i])
				}
			}
			if mode != "healthy" {
				l.meshQUIC.lastLoss.Store(now.UnixNano())
			}
			idle := meshIdleRepair{tail: now.Add(40 * time.Millisecond)}
			idle.wake(l, s.seq, idle.tail)
			// The same burst also consumes both ordinary tail copies.
			c.frames = c.frames[:8]
			if mode == "late" {
				for _, b := range c.frames[2:] {
					read(b)
				}
			}
			readMeshRepairRecords(&st.buf, func([][]byte) { t.Fatal("unexpected data") }, func(seq uint64) {
				if seq != 8 || w.high != 2 && mode != "late" {
					t.Fatal(seq, w.high)
				}
				w.tailGap(l, seq, now)
				if w.tailGap(l, seq, now) {
					t.Fatal("duplicate marker")
				}
			})
			if mode == "legacy" || mode == "healthy" || mode == "late" {
				if len(l.probes) != 0 || mode != "late" && l.meshQUIC.tailSent.Load() != 0 {
					t.Fatal("unexpected feedback")
				}
				return
			}
			if len(l.probes) != 1 || w.high != 2 {
				t.Fatal("missing feedback or changed horizon")
			}
			if mode == "revoked" {
				l.allow = func([]byte) bool { return false }
			}
			h.request(<-l.probes)
			for i := 0; i < 6; i++ {
				h.retry(l, now.Add(time.Duration(100+i*10)*time.Millisecond))
			}
			for _, b := range c.frames[8:] {
				read(b)
			}
			readMeshRepairs(&st.buf, func(group [][]byte) {
				for _, frame := range group {
					read(frame)
				}
			})
			if mode == "revoked" {
				if got != 2 {
					t.Fatal("replayed after revocation", got)
				}
				return
			}
			if got != 8 {
				t.Fatal("incomplete suffix", got)
			}
			for _, b := range c.frames[:8] {
				read(b)
			}
			if got != 8 {
				t.Fatal("duplicate", got)
			}
		})
	}
}

func TestMeshTailWitnessBounds(t *testing.T) {
	l := &overlayLink{probes: make(chan []byte, 4), meshQUIC: new(meshQUICMetrics)}
	var w meshSmallWindow
	w.accept(1)
	w.accept(3)
	for _, n := range []uint64{0, 2, 3, 68, ^uint64(0)} {
		if w.tailGap(l, n, time.Now()) {
			t.Fatal(n)
		}
	}
	if !w.tailGap(l, 4, time.Now()) || w.checked != 0 {
		t.Fatal("skipped interior hole")
	}
	w.feedbackThrough(l, time.Now(), 2)
	if len(l.probes) != 2 {
		t.Fatal("missing interior request")
	}
}

// Identical sequence losses for both negotiated modes. The burst also
// takes both ordinary tail copies. Only the repair stream and subsequent
// feedback survive. Drive the writer clock without wall time or a network.
func TestMeshSuffixReplay(t *testing.T) {
	for _, lost := range []int{1, 2, 6, 16, 32, 64} {
		for _, witness := range []bool{false, true} {
			now := time.Unix(100, 0)
			c := new(smallCapture)
			st := new(meshRepairTestStream)
			h := &meshHistory{witness: witness, reliable: st, requests: make(chan meshGap, 4)}
			l := &overlayLink{history: h, conn: c, probes: make(chan []byte, 4), meshQUIC: new(meshQUICMetrics)}
			l.meshQUIC.cwnd.Store(65536)
			var w meshSmallWindow
			var s meshSmallSender
			got := 0
			read := func(b []byte) {
				pkts, ok := w.decode(b, 1280, nil, l.meshQUIC)
				if !ok {
					t.Fatal("decode")
				}
				got += len(pkts)
			}
			for i := 0; i < 66; i++ {
				if _, err := s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now.Add(time.Duration(i)*2*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				if i < 66-lost {
					read(c.frames[i])
				}
			}
			l.meshQUIC.lastLoss.Store(s.saved.UnixNano())
			idle := meshIdleRepair{tail: s.saved.Add(40 * time.Millisecond)}
			idle.wake(l, s.seq, idle.tail)
			c.frames = nil
			readMeshRepairRecords(&st.buf, func([][]byte) { t.Fatal("unexpected payload") }, func(seq uint64) { w.tailGap(l, seq, s.saved.Add(65*time.Millisecond)) })
			for len(l.probes) > 0 {
				h.request(<-l.probes)
			}
			for i := 0; i < 20; i++ {
				h.retry(l, s.saved.Add(time.Duration(90+i*6)*time.Millisecond))
			}
			for _, f := range c.frames {
				read(f)
			}
			readMeshRepairs(&st.buf, func(group [][]byte) {
				for _, frame := range group {
					read(frame)
				}
			})
			want := 66 - lost
			if witness {
				want = 66
			}
			if got != want {
				t.Fatalf("lost=%d witness=%t got=%d want=%d", lost, witness, got, want)
			}
			t.Logf("suffix=%d witness=%t received=%d retries=%d", lost, witness, got, l.meshQUIC.gapRetries.Load())
		}
	}
}
