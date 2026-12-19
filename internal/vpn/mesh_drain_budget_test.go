package vpn

import (
	"testing"
	"time"
)

// A 92-byte packet alone is easy to repair in pairs. Reproduce a full
// 12-packet batch instead, with a silent previous path and a 40 ms RTT.
func TestMeshFullDrainDeadline(t *testing.T) {
	for _, mode := range []string{"healthy", "moderate", "moderate-stall", "moderate-tight", "revoked", "pto", "no-ack", "resumed", "new-loss", "narrow", "unmarked", "backlog", "expired"} {
		t.Run(mode, func(t *testing.T) {
			base := time.Unix(500, 0)
			m := new(meshQUICMetrics)
			m.rtt.Store(40000)
			switch mode {
			case "moderate", "moderate-stall", "moderate-tight":
				m.latestRTT.Store(60000)
			}
			m.acked.Store(200)
			m.cwnd.Store(65536)
			c := new(smallCapture)
			h := &meshHistory{witness: true, requests: make(chan meshGap, 4), reliable: new(meshRepairTestStream)}
			l := &overlayLink{meshQUIC: m, history: h, conn: c, probes: make(chan []byte, 4), wideBatch: true, queue: make(chan *overlayPacket, 4)}
			var s meshSmallSender
			var w meshSmallWindow
			p := smallPacket("10.77.3.1", "10.77.4.1")
			group := make([][]byte, 12)
			for j := range group {
				group[j] = p
			}
			for j := 0; j < 129; j++ {
				p[28] = byte(j)
				n, err := s.send(l, group, base.Add(time.Duration(j-128)*2*time.Millisecond))
				if err != nil || n != 12 {
					t.Fatal(n, err)
				}
			}
			if _, ok := w.decode(c.frames[0], 1280, nil, m); !ok {
				t.Fatal("first")
			}
			if mode != "unmarked" {
				h.markTail(l, s.seq, base)
			}
			if !w.tailGap(l, s.seq, base.Add(20*time.Millisecond)) {
				t.Fatal("marker")
			}
			for len(l.probes) > 0 {
				h.request(<-l.probes)
			}
			switch mode {
			case "moderate-tight":
				m.inflight.Store(16000)
			case "pto":
				m.consecutivePTO.Store(1)
			case "resumed":
				h.remember(s.seq+1, make([]byte, meshSmallHeader), meshSmallHeader, base)
			case "new-loss":
				m.lossACKs.Store(200)
			case "narrow":
				m.inflight.Store(54000)
			case "backlog":
				l.queue <- new(overlayPacket)
			case "expired":
				base = base.Add(meshDrainTTL)
			}
			turns := 0
			rtt := time.Duration(max(m.rtt.Load(), m.latestRTT.Load())) * time.Microsecond
			for dt := rtt; dt+rtt/2 < meshDrainTTL && h.busy(); dt += 6 * time.Millisecond {
				if mode == "revoked" && turns == 1 {
					l.allow = func([]byte) bool { return false }
				}
				if mode != "moderate-stall" && mode != "no-ack" && mode != "new-loss" {
					m.acked.Add(1)
				}
				h.retry(l, base.Add(dt))
				turns++
			}
			got := len(c.frames) - 129
			for j, b := range c.frames[129:] {
				data, ok := w.decode(b, 1280, nil, m)
				if !ok || len(data) != 12 {
					t.Fatal("bad repair", j)
				}
				for _, p := range data {
					if int(p[28]) != j+1 {
						t.Fatal("order", j)
					}
				}
			}
			t.Logf("batches=%d packets=%d turns=%d", got, got*12, turns)
			switch mode {
			case "moderate":
				if got <= 2*turns || got > 3*turns || m.drainExtra.Load() == 0 {
					t.Fatal("expected intermediate repair rate")
				}
			case "healthy":
				if got != 128 || m.drainExtra.Load() == 0 {
					t.Errorf("missed %d batches", 128-got)
				}
			case "revoked":
				if got > 4 {
					t.Fatal("replayed after revoke")
				}
			case "backlog":
				if got > turns {
					t.Fatal("fresh traffic delayed")
				}
			default:
				if got > 2*turns || m.drainExtra.Load() != 0 {
					t.Fatal("exceeded normal budget")
				}
			}
		})
	}
}

func TestMeshMarkedPairBudget(t *testing.T) {
	for _, mode := range []string{"marked", "unmarked", "pto", "revoked", "narrow", "expired"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			m := new(meshQUICMetrics)
			m.rtt.Store(22000)
			m.acked.Store(40)
			m.cwnd.Store(65536)
			c := new(smallCapture)
			h := &meshHistory{witness: true, requests: make(chan meshGap, 4)}
			l := &overlayLink{meshQUIC: m, history: h, conn: c, probes: make(chan []byte, 4), wideBatch: true, queue: make(chan *overlayPacket, 4)}
			var s meshSmallSender
			p := smallPacket("10.77.1.1", "10.77.2.1")
			group := make([][]byte, 12)
			for i := range group {
				group[i] = p
			}
			for i := 0; i < 2; i++ {
				if n, e := s.send(l, group, now); e != nil || n != 12 {
					t.Fatal(n, e)
				}
			}
			h.pending = meshGap{1, 2}
			h.marked = 2
			want := 1
			switch mode {
			case "marked":
				want = 2
			case "unmarked":
				h.marked = 0
			case "pto":
				m.consecutivePTO.Store(1)
			case "revoked":
				l.allow = func([]byte) bool { return false }
				want = 0
			case "narrow":
				m.inflight.Store(56000)
			case "expired":
				now = now.Add(meshDrainTTL)
			}
			h.retry(l, now.Add(25*time.Millisecond))
			if got := len(c.frames) - 2; got != want {
				t.Fatalf("sent %d, want %d", got, want)
			}
		})
	}
}
