package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// The feedback for two holes can straddle a writer turn. If the next
// datagram is lost, only the second requested frame needs protection.
func TestMeshSplitFeedback(t *testing.T) {
	for _, mode := range []string{"burst", "isolated", "expired", "pto", "no-credit", "backlog", "revoked", "short", "stale-slot", "no-ack"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(900, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			m.acked.Store(7)
			m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			m.lastLoss.Store(now.UnixNano())
			h := newMeshHistory(m)
			r := new(meshRepairTestStream)
			h.reliable = r
			h.witness = true
			c := new(smallCapture)
			l := &overlayLink{conn: c, history: h, meshQUIC: m, queue: make(chan *overlayPacket, 4)}
			var s meshSmallSender
			for i := 1; i <= 3; i++ {
				p := smallPacket("10.77.3.1", "10.77.1.1")
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, now.Add(-20*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			enqueueMeshTestGap(h, 1, 1)
			h.retry(l, now)
			if r.buf.Len() != 0 || len(c.frames) != 4 {
				t.Fatal("first repair")
			}
			at := now.Add(6 * time.Millisecond)
			switch mode {
			case "isolated":
				m.previousLoss.Store(0)
			case "expired":
				at = now.Add(41 * time.Millisecond)
			case "pto":
				m.consecutivePTO.Store(1)
			case "no-credit":
				m.inflight.Store(61000)
			case "backlog":
				l.queue <- new(overlayPacket)
			case "revoked":
				l.allow = func([]byte) bool { return false }
			case "short":
				r.short = true
			case "stale-slot":
				h.cache[1].seq = 0
			case "no-ack":
				m.lossACKs.Store(7)
			}
			enqueueMeshTestGap(h, 3, 3)
			h.retry(l, at)
			delivered := 0
			readMeshRepairs(&r.buf, func(batch [][]byte) {
				for _, b := range batch {
					if binary.BigEndian.Uint64(b[2:]) != 3 {
						t.Fatal("wrong sequence")
					}
					delivered++
				}
			})
			if mode == "burst" {
				if delivered != 1 || len(c.frames) != 4 || h.busy() {
					t.Fatal("missing or duplicate tail")
				}
			} else if delivered != 0 || mode == "revoked" && len(c.frames) != 4 || mode == "short" && len(c.frames) != 5 {
				t.Fatal("unsafe repair or failed fallback")
			}
		})
	}
}
