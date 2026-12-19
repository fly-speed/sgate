package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// Sequence 2 is lost before retirement. At 90 ms, an ACK arrives while
// fresh traffic still has 8 ms to collect. Replay with and without the gate.
func TestMeshGapCreditGate(t *testing.T) {
	for _, tc := range []string{"collect", "retiring", "urgent", "expiring", "full", "unarmed", "budget", "pto", "revoked", "stale", "no-loss", "cooldown", "no-witness"} {
		t.Run(tc, func(t *testing.T) {
			m := new(meshQUICMetrics)
			h := newMeshHistory(m)
			h.witness = tc != "no-witness"
			c := new(smallCapture)
			l := &overlayLink{conn: c, history: h, meshQUIC: m, schedule: new(meshSmallSchedule), queue: make(chan *overlayPacket, 16)}
			start := time.Unix(800, 0)
			var sender meshSmallSender
			p := smallPacket("10.77.3.1", "10.77.4.1")
			for i := 0; i < 4; i++ {
				if _, err := sender.send(l, [][]byte{p}, start.Add(time.Duration(i)*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			m.lastLoss.Store(start.Add(40 * time.Millisecond).UnixNano())
			m.previousLoss.Store(start.Add(35 * time.Millisecond).UnixNano())
			h.pending = meshGap{2, 2}
			h.expires = start.Add(time.Second)
			var idle meshIdleRepair
			defer idle.stop()
			idle.wake(l, sender.seq, start.Add(50*time.Millisecond))
			if idle.waiting == nil || len(c.frames) != 4 {
				t.Fatal("failed to wait for credit")
			}
			for i := 0; i < 5; i++ {
				l.queue <- new(overlayPacket)
			}
			g := &l.schedule.gate
			g.timer = time.NewTimer(time.Hour)
			defer g.timer.Stop()
			g.fullAt = 12
			g.first = start.Add(85 * time.Millisecond)
			g.due = start.Add(98 * time.Millisecond)
			g.publish(meshGateLocal)
			now := start.Add(90 * time.Millisecond)
			m.cwnd.Store(16000)
			switch tc {
			case "retiring":
				h.marked = 4
			case "urgent":
				g.immediate = true
				g.publish(meshGateReady)
			case "expiring":
				g.due = now.Add(time.Millisecond)
			case "full":
				g.fullAt = 5
				g.publish(meshGateLocal)
			case "unarmed":
				g.state.Store(meshGateIdle)
			case "budget":
				m.inflight.Store(14000)
			case "pto":
				m.consecutivePTO.Store(1)
			case "revoked":
				l.allow = func([]byte) bool { return false }
			case "stale":
				now = now.Add(time.Second / 2)
				g.due = now.Add(8 * time.Millisecond)
			case "no-loss":
				m.previousLoss.Store(0)
			case "cooldown":
				h.last = now.Add(-time.Millisecond)
			}
			m.signalRepairCredit()
			if len(idle.credit) != 1 || !idle.takeCredit() {
				t.Fatal("credit")
			}
			<-idle.credit
			idle.stop()
			idle.wake(l, sender.seq, now)
			t.Logf("repairs=%d timer=%t", len(c.frames)-4, idle.tick != nil)
			if tc == "collect" || tc == "retiring" {
				if len(c.frames) != 5 || binary.BigEndian.Uint64(c.frames[4][2:]) != 2 || idle.tick != nil {
					t.Fatal("missed credit turn")
				}
			} else if len(c.frames) != 4 {
				t.Fatal("unexpected repair")
			}
			if len(l.queue) != 5 {
				t.Fatal("disturbed fresh queue")
			}
		})
	}
}

func TestMeshTailCredit(t *testing.T) {
	for _, mode := range []string{"ack", "fresh", "revoked", "expired", "gap"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.cwnd.Store(4000)
			m.inflight.Store(3600)
			h := newMeshHistory(m)
			c := new(smallCapture)
			l := &overlayLink{conn: c, history: h, meshQUIC: m}
			now := time.Now()
			var s meshSmallSender
			for range 2 {
				if _, err := s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
					t.Fatal(err)
				}
			}
			r := meshIdleRepair{tail: now.Add(40 * time.Millisecond)}
			defer r.stop()
			r.wake(l, s.seq, r.tail)
			if r.next(h) != h.requests || r.creditSignal() == nil || r.tick == nil {
				t.Fatal("no credit subscription or gap input")
			}
			if mode == "fresh" {
				s.saved = now.Add(45 * time.Millisecond)
				r.sent(&s)
				if r.creditSignal() != nil || m.credit.Load() != nil || !r.tail.Equal(s.saved.Add(40*time.Millisecond)) {
					t.Fatal("obsolete tail")
				}
				return
			}
			if mode == "gap" {
				h.pending = meshGap{1, 1}
				h.expires = now.Add(time.Second)
				r.next(h)
				if r.tailCredit || !r.fast {
					t.Fatal("gap must preempt tail")
				}
				return
			}
			m.inflight.Store(500)
			m.signalRepairCredit()
			select {
			case <-r.creditSignal():
			default:
				t.Fatal("missed window")
			}
			if !r.takeCredit() {
				t.Fatal("credit lost")
			}
			r.stop()
			at := now.Add(42 * time.Millisecond)
			if mode == "revoked" {
				l.allow = func([]byte) bool { return false }
			}
			if mode == "expired" {
				at = now.Add(151 * time.Millisecond)
			}
			r.wake(l, s.seq, at)
			if len(c.frames) != map[string]int{"ack": 4, "revoked": 2, "expired": 2}[mode] || r.tick != nil || m.credit.Load() != nil {
				t.Fatal("unexpected tail", len(c.frames))
			}
		})
	}
}

func TestMeshTailResidualWindow(t *testing.T) {
	for _, mode := range []string{"ready", "no-ack", "pto", "stale", "blocked", "healthy", "small", "already"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.cwnd.Store(4000)
			m.inflight.Store(3808)
			m.acked.Store(2)
			m.lossACKs.Store(1)
			m.rtt.Store(15000)
			h := newMeshHistory(m)
			stream := new(meshRepairTestStream)
			h.witness = true
			h.reliable = stream
			now := time.Now()
			m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			m.lastLoss.Store(now.UnixNano())
			c := new(smallCapture)
			l := &overlayLink{conn: c, meshQUIC: m, history: h, queue: make(chan *overlayPacket, 1)}
			h.cache[3] = meshHistoryFrame{seq: 3, when: now.Add(-40 * time.Millisecond)}
			switch mode {
			case "no-ack":
				m.acked.Store(1)
			case "pto":
				m.consecutivePTO.Store(1)
			case "stale":
				h.cache[3].when = now.Add(-time.Second)
			case "blocked":
				l.queue <- nil
			case "healthy":
				m.previousLoss.Store(0)
			case "small":
				m.inflight.Store(3809)
			case "already":
				h.lastHintSeq = 3
			}
			r := meshIdleRepair{tail: now}
			defer r.stop()
			r.wake(l, 3, now)
			if mode == "ready" {
				if h.lastHintSeq != 3 || !r.tailCredit || r.tick == nil {
					t.Fatal("missing hint or full-frame wake")
				}
				r.stop()
				r.wake(l, 3, now.Add(40*time.Millisecond))
			}
			want := uint64(0)
			if mode == "ready" {
				want = 1
			}
			if m.tailSent.Load() != want || len(c.frames) != 0 || h.marked != 0 {
				t.Fatalf("unexpected marker %d or data", m.tailSent.Load())
			}
		})
	}
}
