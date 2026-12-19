package vpn

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshRetirementCoalesces(t *testing.T) {
	l := &overlayLink{history: &meshHistory{witness: true}, probes: make(chan []byte, 8)}
	for i := 0; i < 64; i++ {
		l.notifyRetirement()
	}
	if len(l.probes) != 1 {
		t.Fatalf("one writer notification per pending retirement, got %d", len(l.probes))
	}
}

func TestMeshRetirementFullFeedback(t *testing.T) {
	for _, fill := range []int{0, 1, 8} {
		stream := new(meshRepairTestStream)
		h := &meshHistory{witness: true, reliable: stream}
		l := &overlayLink{history: h, probes: make(chan []byte, 8), meshQUIC: new(meshQUICMetrics)}
		for i := 0; i < fill; i++ {
			l.probes <- []byte{byte(i + 1)}
		}
		for i := 1; i <= 3; i++ {
			h.cache[i].seq = uint64(i)
			h.cache[i].when = time.Now()
		}
		for i := 0; i < 32; i++ {
			l.notifyRetirement()
		}
		if len(l.probes) != max(1, fill) {
			t.Fatalf("consumed feedback capacity at fill %d", fill)
		}
		for i := 0; i < max(1, fill); i++ {
			b := <-l.probes
			if fill == 0 && b != nil || fill > 0 && (len(b) != 1 || b[0] != byte(i+1)) {
				t.Fatal("probe lost or reordered")
			}
			l.consumeRetirement(1)
			if h.marked != 1 || l.meshQUIC.tailSent.Load() != 1 {
				t.Fatal("first dequeue must cover switch exactly once")
			}
		}
		l.consumeRetirement(2)
		if h.marked != 1 {
			t.Fatal("stale wake marked new data")
		}
		l.notifyRetirement()
		if len(l.probes) != 1 || <-l.probes != nil {
			t.Fatal("did not rearm")
		}
		l.consumeRetirement(3)
		if h.marked != 3 || l.meshQUIC.tailSent.Load() != 2 {
			t.Fatal("next switch not covered")
		}
	}
}

func TestMeshPreSwitchWitness(t *testing.T) {
	for _, mode := range []string{"advisory", "upgrade", "healthy", "pto", "backlog", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			m.lastLoss.Store(now.UnixNano())
			m.previousLoss.Store(now.Add(-10 * time.Millisecond).UnixNano())
			stream := new(meshRepairTestStream)
			h := &meshHistory{witness: mode != "legacy", reliable: stream}
			l := &overlayLink{history: h, meshQUIC: m, probes: make(chan []byte, 8), queue: make(chan *overlayPacket, 1)}
			for i := uint64(4); i <= 5; i++ {
				h.cache[i] = meshHistoryFrame{seq: i, when: now}
			}
			switch mode {
			case "healthy":
				m.previousLoss.Store(0)
			case "pto":
				m.consecutivePTO.Store(1)
			case "backlog":
				l.queue <- nil
			}
			for range 8 {
				l.prepareSwitch(now)
			}
			if mode == "legacy" || mode == "healthy" || mode == "pto" {
				if len(l.probes) != 0 {
					t.Fatal("unneeded writer wake")
				}
				return
			}
			if mode == "upgrade" {
				l.notifyRetirement()
				l.prepareSwitch(now)
			}
			if len(l.probes) != 1 || <-l.probes != nil {
				t.Fatal("expected one wake")
			}
			l.consumeRetirement(5)
			switch mode {
			case "upgrade":
				if h.marked != 5 || h.lastHintSeq != 5 || m.tailSent.Load() != 1 {
					t.Fatal("lost final marker")
				}
			case "backlog":
				if m.tailSent.Load() != 0 {
					t.Fatal("delayed data")
				}
			default:
				if h.marked != 0 || h.lastHintSeq != 4 || m.tailSent.Load() != 1 {
					t.Fatal("advisory granted drain or missed predecessor")
				}
			}
		})
	}
}

// Both cases lose the last four frames on a quiet link. The real switch
// still publishes the final sequence, even if the earlier hint was lost.
func TestMeshPreSwitchTailReplay(t *testing.T) {
	for _, mode := range []string{"retireOnly", "early", "lostHint"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			m.lastLoss.Store(now.UnixNano())
			m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			stream := new(meshRepairTestStream)
			h := &meshHistory{witness: true, reliable: stream}
			l := &overlayLink{history: h, meshQUIC: m, probes: make(chan []byte, 8)}
			w := meshSmallWindow{high: 6, checked: 6}
			rx := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
			for i := uint64(1); i <= 10; i++ {
				h.cache[i] = meshHistoryFrame{seq: i, when: now}
			}
			requested := uint64(6)
			deliver := func(at time.Time) {
				t.Helper()
				if <-l.probes != nil {
					t.Fatal("not a writer token")
				}
				l.consumeRetirement(10)
				readMeshRepairRecords(&stream.buf, nil, func(seq uint64) {
					if !w.tailGap(rx, seq, at) {
						t.Fatal("missing tail")
					}
				})
				if len(rx.probes) != 1 {
					t.Fatal("missing feedback")
				}
				b := <-rx.probes
				if len(b) != 17 || binary.BigEndian.Uint64(b[1:]) != requested+1 {
					t.Fatal("overlap or hole")
				}
				requested = binary.BigEndian.Uint64(b[9:])
				if w.high != 6 {
					t.Fatal("marker advanced receive window")
				}
			}
			if mode != "retireOnly" {
				l.prepareSwitch(now)
				if len(l.probes) != 1 {
					t.Fatal("missing advisory")
				}
				if mode == "early" {
					deliver(now)
					if requested != 9 {
						t.Fatal(requested)
					}
				} else {
					<-l.probes
					l.consumeRetirement(10)
					stream.buf.Reset()
				}
			}
			l.notifyRetirement()
			if len(l.probes) != 1 {
				t.Fatal("missing retirement")
			}
			deliver(now.Add(meshRelaySettle))
			if requested != 10 || h.marked != 10 {
				t.Fatal("unprotected tail")
			}
		})
	}
}

func TestMeshPreSwitchResidualCredit(t *testing.T) {
	now := time.Now()
	m := new(meshQUICMetrics)
	m.cwnd.Store(2400)
	m.inflight.Store(2208)
	m.lastLoss.Store(now.UnixNano())
	m.previousLoss.Store(now.Add(-10 * time.Millisecond).UnixNano())
	m.lossACKs.Store(3)
	m.acked.Store(3)
	h := &meshHistory{witness: true, reliable: new(meshRepairTestStream)}
	h.cache[4] = meshHistoryFrame{seq: 4, when: now}
	l := &overlayLink{history: h, meshQUIC: m, probes: make(chan []byte, 1)}
	l.prepareSwitch(now)
	if len(l.probes) != 0 {
		t.Fatal("no ACK progress")
	}
	m.acked.Add(1)
	h.hintBurst(l, 5, now)
	if h.lastHintSeq != 0 {
		t.Fatal("ordinary burst borrowed switch credit")
	}
	l.prepareSwitch(now)
	if len(l.probes) != 1 {
		t.Fatal("missing advisory")
	}
	<-l.probes
	m.inflight.Add(1)
	l.consumeRetirement(5)
	if h.lastHintSeq != 0 {
		t.Fatal("writer failed to recheck credit")
	}
	m.inflight.Store(2208)
	l.prepareSwitch(now)
	l.consumeRetirement(5)
	if h.lastHintSeq != 4 || h.marked != 0 || m.tailSent.Load() != 1 {
		t.Fatal("expected only an advisory")
	}
}

func TestMeshRelayBurstCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &overlayLink{ctx: ctx, queue: make(chan *overlayPacket, 2)}
	burst := &meshRelayBurst{at: time.Now()}
	p := smallPacket("10.77.1.1", "10.77.2.1")
	send := func() bool { return l.enqueuePacket(p, true, nil, 0, "a", true, nil, burst) }
	if !send() || len(l.queue) != 1 {
		t.Fatal("missing first packet")
	}
	defer overlayPackets.Put(<-l.queue)
	cancel()
	if send() || len(l.queue) != 0 {
		t.Fatal("canceled mid-burst")
	}
}

func TestMeshPreSwitchQuietTail(t *testing.T) {
	now := time.Now()
	m := new(meshQUICMetrics)
	m.cwnd.Store(16000)
	m.rtt.Store(60000)
	m.lastLoss.Store(now.UnixNano())
	m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
	for _, tt := range []struct {
		age       time.Duration
		switching bool
		want      uint64
	}{
		{79 * time.Millisecond, true, 9}, {80 * time.Millisecond, true, 10}, {80 * time.Millisecond, false, 9}, {meshDrainTTL, true, 0},
	} {
		stream := new(meshRepairTestStream)
		h := &meshHistory{witness: true, reliable: stream}
		l := &overlayLink{meshQUIC: m, history: h}
		for i := uint64(9); i <= 10; i++ {
			h.cache[i] = meshHistoryFrame{seq: i, when: now.Add(-tt.age)}
		}
		h.hintTail(l, 10, now, tt.switching)
		if h.lastHintSeq != tt.want || h.marked != 0 {
			t.Fatalf("%+v: hint %d marked %d", tt, h.lastHintSeq, h.marked)
		}
		if tt.want == 10 {
			m.acked.Store(19)
			h.markTail(l, 10, now.Add(time.Millisecond))
			if h.marked != 10 || h.drainACK != 19 {
				t.Fatal("advisory suppressed retirement")
			}
		}
	}
}

func TestMeshPreSwitchShortSuffix(t *testing.T) {
	now := time.Now()
	for n := uint64(1); n <= 4; n++ {
		m := new(meshQUICMetrics)
		m.cwnd.Store(16000)
		m.rtt.Store(60000)
		m.lastLoss.Store(now.UnixNano())
		m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
		h := &meshHistory{witness: true, reliable: new(meshRepairTestStream), lastHintSeq: 8, lastHint: now.Add(-time.Second)}
		l := &overlayLink{meshQUIC: m, history: h}
		for i := uint64(8); i <= 8+n; i++ {
			h.cache[i] = meshHistoryFrame{seq: i, when: now.Add(-80 * time.Millisecond)}
		}
		h.hintTail(l, 8+n, now.Add(-time.Millisecond), true)
		h.hintTail(l, 8+n, now, false)
		if m.tailSent.Load() != 0 {
			t.Fatal("premature short suffix")
		}
		h.hintTail(l, 8+n, now, true)
		h.hintTail(l, 8+n, now.Add(50*time.Millisecond), true)
		if h.lastHintSeq != 8+n || h.marked != 0 || m.tailSent.Load() != 1 {
			t.Fatal("missed or repeated advisory", n)
		}
	}
}

func TestMeshPreSwitchFirstBurst(t *testing.T) {
	for _, mode := range []string{"fresh", "stale", "busy", "pto", "no-progress", "few", "legacy", "low-credit"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			m := new(meshQUICMetrics)
			l := &overlayLink{meshQUIC: m, history: &meshHistory{witness: true}, multiHop: true, routing: true, queue: make(chan *overlayPacket, 1), probes: make(chan []byte, 2)}
			q := &l.quality
			q.sampleLinkStall(now.Add(-time.Second), m, nil, l)
			m.acked.Store(20)
			m.timeLoss.Store(9)
			m.smallFrames.Store(25)
			m.cwnd.Store(9000)
			m.lastLoss.Store(now.UnixNano())
			m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			switch mode {
			case "stale":
				m.lastLoss.Store(now.Add(-time.Second).UnixNano())
				m.previousLoss.Store(now.Add(-time.Second - time.Millisecond).UnixNano())
			case "busy":
				l.queue <- nil
			case "pto":
				m.consecutivePTO.Store(1)
			case "few":
				m.timeLoss.Store(2)
			case "legacy":
				l.multiHop = false
			case "no-progress":
				m.acked.Store(0)
			case "low-credit":
				m.inflight.Store(8999)
			}
			if q.sampleLinkStall(now, m, nil, l) || q.outgoing.Degraded {
				t.Fatal("single sample changed route")
			}
			if (l.retirementPending.Load() == meshPreSwitch) != (mode == "fresh") || (len(l.probes) == 1) != (mode == "fresh") {
				t.Fatal("incorrect advisory")
			}
		})
	}
}

func TestMeshPreSwitchQueuedBatch(t *testing.T) {
	for _, mode := range []string{"drained", "stillQueued", "retired", "pto", "credit", "expired", "busy"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			m.lastLoss.Store(now.UnixNano())
			m.previousLoss.Store(now.Add(-10 * time.Millisecond).UnixNano())
			h := &meshHistory{witness: true, reliable: new(meshRepairTestStream)}
			l := &overlayLink{history: h, meshQUIC: m, queue: make(chan *overlayPacket, 1), probes: make(chan []byte, 1)}
			l.queue <- nil
			l.prepareSwitch(now)
			if len(l.probes) != 1 || <-l.probes != nil || !l.consumeRetirement(5) || m.tailSent.Load() != 0 {
				t.Fatal("expected deferred hint without transmission")
			}
			<-l.queue
			h.cache[5] = meshHistoryFrame{seq: 5, when: now}
			h.cache[6] = meshHistoryFrame{seq: 6, when: now}
			switch mode {
			case "stillQueued":
				l.queue <- nil
			case "retired":
				l.notifyRetirement()
			case "pto":
				m.consecutivePTO.Store(1)
			case "credit":
				m.inflight.Store(64000)
			case "expired":
				m.lastLoss.Store(now.Add(-time.Second).UnixNano())
				m.previousLoss.Store(now.Add(-time.Second - time.Millisecond).UnixNano())
			case "busy":
				h.pending.first, h.pending.last = 2, 4
			}
			l.finishSwitchHint(6)
			if mode == "drained" {
				if h.lastHintSeq != 5 || h.marked != 0 || m.tailSent.Load() != 1 || len(l.probes) != 0 {
					t.Fatal("missing predecessor or unnecessary wake")
				}
			} else if m.tailSent.Load() != 0 {
				t.Fatal("sent without fresh eligibility")
			}
			if mode == "retired" && (len(l.probes) != 1 || <-l.probes != nil || l.consumeRetirement(6) || h.marked != 6 || m.tailSent.Load() != 1) {
				t.Fatal("lost final marker")
			}
		})
	}
}
