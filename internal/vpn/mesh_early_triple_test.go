package vpn

import (
	"testing"
	"time"
)

func TestMeshEarlyTriple(t *testing.T) {
	for _, mode := range []string{"ready", "stale", "noAck", "pto", "queue", "credit", "two", "denied"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(500, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			c := new(smallCapture)
			stream := new(meshRepairTestStream)
			h := newMeshHistory(m)
			h.reliable = stream
			h.witness = true
			l := &overlayLink{conn: c, meshQUIC: m, history: h, wideBatch: true, queue: make(chan *overlayPacket, 4)}
			var s meshSmallSender
			for i := 1; i <= 3; i++ {
				p := smallPacket("10.77.2.1", "10.77.3.1")
				p[28] = byte(i)
				var group [][]byte
				for range 12 {
					group = append(group, p)
				}
				if n, e := s.send(l, group, now); n != 12 || e != nil {
					t.Fatal(n, e)
				}
			}
			m.lastLoss.Store(now.UnixNano())
			m.lossACKs.Store(1)
			m.acked.Store(9)
			last := uint64(3)
			switch mode {
			case "stale":
				now = now.Add(100 * time.Millisecond)
			case "noAck":
				m.acked.Store(8)
			case "pto":
				m.consecutivePTO.Store(1)
			case "queue":
				l.queue <- new(overlayPacket)
			case "credit":
				m.inflight.Store(53000)
			case "two":
				last = 2
			case "denied":
				l.allow = func(p []byte) bool { return p[28] != 2 }
			}
			enqueueMeshTestGap(h, 1, last)
			h.retry(l, now.Add(time.Millisecond))
			t.Logf("stream=%d datagrams=%d", m.gapReliable.Load(), len(c.frames)-3)
			if mode == "ready" {
				if m.gapReliable.Load() != 3 || len(c.frames) != 3 || h.busy() {
					t.Fatal("incomplete first turn")
				}
			} else if m.gapReliable.Load() != 0 {
				t.Fatal("unexpected stream")
			}
		})
	}
}
