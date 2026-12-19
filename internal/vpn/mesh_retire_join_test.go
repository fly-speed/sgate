package vpn

import (
	"testing"
	"time"
)

func TestMeshRetireAdjacent(t *testing.T) {
	for _, mode := range []string{"drain", "burst", "normal", "revoked", "backlog", "stale", "pto"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			h := newMeshHistory(m)
			c := new(smallCapture)
			l := &overlayLink{meshQUIC: m, history: h, conn: c, queue: make(chan *overlayPacket, 4)}
			now := time.Unix(900, 0)
			var s meshSmallSender
			for i := 1; i <= 16; i++ {
				p := smallPacket("10.77.3.1", "10.77.4.1")
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
			}
			h.witness = true
			h.marked = s.seq
			switch mode {
			case "normal":
				h.marked = 0
			case "burst":
				h.marked = 0
				m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
				m.lastLoss.Store(now.UnixNano())
			case "revoked":
				l.allow = func(p []byte) bool { return p[28] != 2 }
			case "backlog":
				l.queue <- new(overlayPacket)
			case "pto":
				m.consecutivePTO.Store(1)
			case "stale":
				now = now.Add(meshDrainTTL)
			}
			for i := uint64(1); i <= 16; i++ {
				enqueueMeshTestGap(h, i, i)
			}
			var w meshSmallWindow
			for i := 1; i <= 4; i++ {
				h.retry(l, now.Add(time.Duration(i)*6*time.Millisecond))
			}
			count := 0
			for _, frame := range c.frames[16:] {
				packets, _ := w.decode(frame, 1280, nil, m)
				for _, p := range packets {
					if mode == "revoked" && p[28] == 2 {
						t.Fatal("revoked")
					}
					count++
				}
			}
			t.Logf("four turns packets=%d merged=%d", count, m.gapMerged.Load())
			if mode == "burst" || mode == "drain" {
				if count != 16 {
					t.Fatal("short recovery")
				}
			} else if mode != "revoked" && count != 4 {
				t.Fatal("unexpected acceleration")
			}
		})
	}
}
