package congestion

import (
	"math/rand/v2"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// BBRv1-style model. Bandwidth is delivered bytes per second, never
// application writes. Samples span both the send and ACK clocks.
type bbrMode uint8

const (
	startup bbrMode = iota
	drain
	probeBW
	probeRTT
	highGain = 2.885
)

type deliveryMark struct {
	delivered            int64
	ackAt, sentAt, first time.Time
	limited              bool
}
type BBRSender struct {
	trace                         *bbrTrace
	rtt                           *utils.RTTStats
	pace                          *pacer
	mtu, cwnd, saved, probeWindow protocol.ByteCount
	mode                          bbrMode
	marks                         map[protocol.PacketNumber]deliveryMark
	delivered, roundEnd           int64
	acked, lost                   protocol.ByteCount
	loss                          float64
	constrained                   bool
	lastBulk, lastProbe           time.Time
	lastDelivery                  time.Time
	deliveryRate                  float64
	lastAck, firstSent            time.Time
	minRTT                        time.Duration
	stamp, phaseAt, probeUntil    time.Time
	rates                         [10]float64
	round, phase, flat            int
	bw, full, pacing              float64
	last, cut                     protocol.PacketNumber
	recovery, probeRound, idle    bool
}

func NewBBRSender(rtt *utils.RTTStats, mtu protocol.ByteCount) *BBRSender {
	b := &BBRSender{mtu: mtu, cwnd: initialCongestionWindow * mtu, rtt: rtt, marks: make(map[protocol.PacketNumber]deliveryMark)}
	b.pacing = float64(b.cwnd) * highGain / 0.1
	b.pace = &pacer{burstPackets: 10, maxDatagramSize: mtu, adjustedBandwidth: func() uint64 { return uint64(max(1., b.pacing)) }}
	if !traceUntil.IsZero() && time.Now().Before(traceUntil) {
		b.trace = &bbrTrace{id: traceSequence.Add(1)}
	}
	return b
}

// Probe below the delivery BDP rather than draining a busy WAN path
// to four packets. Freeze the target for the entire drain and hold.
// A stale rate, inflation or congestion falls back to the small probe.
func (b *BBRSender) probeBudget(now time.Time) protocol.ByteCount {
	floor := 4 * b.mtu
	if b.mode != probeBW || b.minRTT < 80*time.Millisecond || b.constrained || b.loss >= .16 || b.rtt.SmoothedRTT() > b.minRTT*5/4 || b.lastDelivery.IsZero() || now.Sub(b.lastDelivery) > 4*b.minRTT {
		return floor
	}
	half := protocol.ByteCount(min(b.deliveryRate, b.bw) * b.minRTT.Seconds() / 2)
	return max(floor, min(half, b.cwnd/3, 64*b.mtu))
}

// Accumulate up to 8ms of credit after exhaustion. Let a GSO batch
// consume the remaining whole datagrams without waiting again.
func (b *BBRSender) budgetTarget() protocol.ByteCount {
	if b.pace.budgetAtLastSent >= b.mtu {
		return b.mtu
	}
	if b.mode == startup && b.minRTT >= 80*time.Millisecond && !b.constrained && b.cwnd >= 32*b.mtu {
		// Amortize WAN timer wakes without delaying an isolated packet.
		return min(6, max(1, protocol.ByteCount(b.pacing*.005)/b.mtu)) * b.mtu
	}
	if b.mode != probeBW && !(b.mode == probeRTT && b.probeWindow >= 16*b.mtu) {
		return b.mtu
	}
	delay := .004
	// Random loss may keep recovery active for whole rounds. Preserve
	// batching until queue inflation or congestion actually warrants a cut.
	if b.mode == probeBW && b.minRTT >= 80*time.Millisecond && !b.constrained && b.rtt.SmoothedRTT() <= b.minRTT*5/4 {
		delay = .009
	}
	return min(8, max(1, protocol.ByteCount(b.pacing*delay)/b.mtu)) * b.mtu
}
func (b *BBRSender) TimeUntilSend(protocol.ByteCount) time.Time {
	return b.pace.timeForBudget(b.budgetTarget())
}
func (b *BBRSender) HasPacingBudget(t time.Time) bool        { return b.pace.Budget(t) >= b.budgetTarget() }
func (b *BBRSender) CanSend(n protocol.ByteCount) bool       { return n < b.cwnd }
func (b *BBRSender) InSlowStart() bool                       { return b.mode == startup }
func (b *BBRSender) InRecovery() bool                        { return b.recovery }
func (b *BBRSender) GetCongestionWindow() protocol.ByteCount { return b.cwnd }
func (b *BBRSender) MaybeExitSlowStart()                     {}
func (b *BBRSender) SetMaxDatagramSize(n protocol.ByteCount) {
	b.mtu = n
	b.pace.SetMaxDatagramSize(n)
	b.cwnd = max(b.cwnd, 4*n)
}
func (b *BBRSender) OnPacketSent(now time.Time, in protocol.ByteCount, pn protocol.PacketNumber, n protocol.ByteCount, ack bool) {
	if !ack {
		return
	}
	// Large control records can also look like a delivery round. Detect
	// the transition back to a real flight, not just the first packet after
	// a gap. Do not reopen a congested window or bypass pacing.
	if in >= 4*b.mtu && n >= b.mtu*3/4 {
		if b.trace != nil && b.trace.next.Sub(now) > 500*time.Millisecond {
			b.trace.next = now
		}
		if now.Sub(b.lastBulk) > max(1500*time.Millisecond, 6*b.minRTT) {
			if b.trace != nil {
				b.sample(now, in, "attempt")
			}
			b.resumeBulk(now)
			if b.trace != nil {
				b.sample(now, in, "result")
				b.trace.next = now.Add(200 * time.Millisecond)
			}
		}
		b.lastBulk = now
	}
	b.pace.SentPacket(now, n)
	b.last = pn
	if in <= n || b.lastAck.IsZero() {
		b.idle = !b.lastAck.IsZero() && now.Sub(b.lastAck) > max(b.minRTT, time.Second)
		b.firstSent = now
		b.lastAck = now
	}
	// Retired key spaces can discard outstanding packets without a loss callback.
	if len(b.marks) >= protocol.MaxOutstandingSentPackets {
		clear(b.marks)
	}
	b.marks[pn] = deliveryMark{b.delivered, b.lastAck, now, b.firstSent, in < b.cwnd/2 && now.Sub(b.lastAck) > b.minRTT}
}

// Resume from a recent, sustained delivery sample, never from the
// startup pacing gain. The existing pacer still limits the first burst.
func (b *BBRSender) resumeBulk(now time.Time) {
	if b.minRTT < 80*time.Millisecond || b.mode != probeBW || b.constrained || now.Sub(b.lastProbe) <= 10*time.Second || b.rtt.SmoothedRTT() > b.minRTT*5/4 {
		return
	}
	initial := float64(initialCongestionWindow*b.mtu) / b.minRTT.Seconds()
	warm := !b.lastDelivery.IsZero() && now.Sub(b.lastDelivery) < 2*time.Minute && now.Sub(b.lastBulk) >= 10*time.Second
	if warm && !b.recovery {
		// Don't apply stale loss from a completed transfer to a new flight.
		b.loss *= .5
	}
	if b.loss >= .16 || b.bw >= initial {
		return
	}
	b.mode = startup
	b.flat, b.full = 0, 0
	b.lastProbe = now
	if warm && !b.recovery {
		b.cwnd = max(b.cwnd, min(initialCongestionWindow*b.mtu, protocol.ByteCount(b.deliveryRate*b.minRTT.Seconds()/2)))
		b.pacing = max(b.pacing, min(2*initial, b.deliveryRate*.6))
	}
	b.pacing = max(b.pacing, float64(min(b.cwnd, initialCongestionWindow*b.mtu))/b.minRTT.Seconds())
}

func (b *BBRSender) enterBW(now time.Time) {
	b.mode = probeBW
	b.phase = rand.IntN(7)
	if b.phase >= 1 {
		b.phase++
	}
	b.phaseAt = now
}
func (b *BBRSender) OnPacketAcked(pn protocol.PacketNumber, n, in protocol.ByteCount, now time.Time) {
	m, ok := b.marks[pn]
	if !ok {
		return
	}
	delete(b.marks, pn)
	b.delivered += int64(n)
	if b.trace != nil {
		b.sample(now, in, "ack")
	}
	b.lastAck = now
	if m.sentAt.After(b.firstSent) {
		b.firstSent = m.sentAt
	}
	// Heartbeats and sparse tunnel ACKs are application-limited. They
	// cannot measure path capacity. Aging one slot per heartbeat otherwise
	// erases the full bandwidth filter and exits startup before bulk begins.
	// Still process recovery boundaries and let an active ProbeRTT finish.
	if b.recovery && pn > b.cut {
		b.recovery, b.constrained = false, false
	}
	if n < b.mtu*3/4 && in <= 4*b.mtu && b.mode != probeRTT {
		b.idle = true
		return
	}
	round := m.delivered >= b.roundEnd
	if round {
		if total := b.acked + b.lost; total >= 8*b.mtu {
			b.loss = .75*b.loss + .25*float64(b.lost)/float64(total)
		}
		if b.acked >= 32*b.mtu && b.minRTT >= 80*time.Millisecond && !b.constrained && b.rtt.SmoothedRTT() <= b.minRTT*5/4 && b.mode == probeBW {
			b.lastDelivery = now
			b.deliveryRate = min(b.bw, float64(b.acked)/b.minRTT.Seconds())
		}
		b.acked, b.lost = 0, 0
		b.roundEnd = b.delivered
		b.round = (b.round + 1) % len(b.rates)
		b.rates[b.round] = 0
		b.bw = 0
		for _, v := range b.rates {
			b.bw = max(b.bw, v)
		}
	}
	b.acked += n
	interval := max(now.Sub(m.ackAt), m.sentAt.Sub(m.first))
	if interval > 0 && interval >= b.minRTT/2 {
		rate := float64(b.delivered-m.delivered) / interval.Seconds()
		if !m.limited || rate >= b.bw {
			b.rates[b.round] = max(b.rates[b.round], rate)
			b.bw = max(b.bw, rate)
		}
	}
	r := b.rtt.LatestRTT()
	if r <= 0 {
		r = now.Sub(m.sentAt)
	}
	expired := !b.stamp.IsZero() && now.Sub(b.stamp) >= 10*time.Second
	if r > 0 && (b.minRTT == 0 || r < b.minRTT || (expired && b.idle)) {
		b.minRTT = r
		b.stamp = now
	}
	if b.minRTT <= 0 || b.bw <= 0 {
		return
	}

	if b.mode == startup && round && !m.limited {
		if b.bw >= 1.25*b.full {
			b.full = b.bw
			b.flat = 0
		} else {
			b.flat++
		}
		// A climbing RTT can precede a full bandwidth plateau by several
		// rounds. Drain early instead of growing into the bottleneck queue.
		if b.minRTT >= 80*time.Millisecond && b.cwnd >= 64*b.mtu && b.rtt.SmoothedRTT() > b.minRTT*5/4 {
			b.flat = 3
		}
		if b.flat >= 3 {
			b.mode = drain
		}
	}
	bdp := b.bw * b.minRTT.Seconds()
	if b.mode == drain && float64(in-n) <= max(bdp, float64(4*b.mtu)) {
		b.enterBW(now)
	}
	if expired && !b.idle && b.mode != probeRTT {
		b.probeWindow = b.probeBudget(now)
		if r > 0 {
			b.minRTT = r
		}
		b.stamp = now
		b.saved = b.cwnd
		b.mode = probeRTT
		b.probeUntil = time.Time{}
		if b.trace != nil {
			b.sample(now, in, "rtt_enter")
		}
	}
	b.idle = false
	if b.mode == probeRTT {
		b.cwnd = b.probeWindow
		if b.probeUntil.IsZero() && in <= b.probeWindow+b.mtu {
			b.probeUntil = now.Add(200 * time.Millisecond)
			b.probeRound = false
			b.roundEnd = b.delivered
		} else if !b.probeUntil.IsZero() {
			b.probeRound = b.probeRound || round
			if b.probeRound && !now.Before(b.probeUntil) {
				if b.trace != nil {
					b.sample(now, in, "rtt_exit")
				}
				b.cwnd = b.saved
				b.stamp = now
				if b.flat < 3 {
					b.mode = startup
				} else {
					b.enterBW(now)
				}
			}
		}
		if b.mode == probeRTT {
			b.pacing = b.bw
			return
		}
	}
	gain, cgain := 1., 2.
	switch b.mode {
	case startup:
		gain, cgain = highGain, highGain
		if b.minRTT >= 80*time.Millisecond {
			gain, cgain = 1.85, 2
		}
	case drain:
		gain = 1 / highGain
	case probeBW:
		if now.Sub(b.phaseAt) >= b.minRTT {
			b.phase = (b.phase + 1) % 8
			b.phaseAt = now
		}
		gain = [8]float64{1.25, .75, 1, 1, 1, 1, 1, 1}[b.phase]
	}
	// Delivery rate excludes losses. Only replenish modest loss when
	// the RTT shows no persistent queue. Never compensate an ECN cut.
	if b.mode == probeBW && !b.constrained && b.rtt.SmoothedRTT() <= b.minRTT*5/4 && b.loss < .16 {
		// Under sustained WAN loss avoid a large probe followed by a
		// deep drain. Compensate only while measured RTT remains close
		// to the path minimum. ECN and severe loss retain their cuts.
		if b.minRTT >= 100*time.Millisecond && b.loss >= .04 && b.rtt.SmoothedRTT() <= b.minRTT*9/8 {
			gain = (1 + (gain-1)*.5) / (1 - min(.13, b.loss))
		} else {
			gain /= 1 - min(.10, b.loss)
		}
	}
	gain = b.queueGain(gain)
	rate := gain * b.bw
	if b.mode == startup {
		if b.minRTT >= 80*time.Millisecond {
			// Retain an initial flight floor, not a peak from a compressed ACK train.
			rate = max(float64(initialCongestionWindow*b.mtu)/b.minRTT.Seconds(), rate)
		} else {
			rate = max(b.pacing, rate)
		}
	}
	b.pacing = min(rate, 1e10)
	if b.mode == probeBW && b.minRTT >= 80*time.Millisecond && b.rtt.SmoothedRTT() > b.minRTT*5/4 {
		cgain = 1.5
	}
	target := protocol.ByteCount(cgain*bdp) + 3*b.mtu
	if b.constrained {
		b.cwnd = min(b.cwnd, target)
	} else if b.mode == startup {
		b.cwnd += n
		if b.minRTT >= 80*time.Millisecond {
			b.cwnd = min(b.cwnd, max(2*initialCongestionWindow*b.mtu, target))
		}
	} else {
		b.cwnd = min(b.cwnd+n, target)
	}
	b.cwnd = min(b.mtu*protocol.MaxCongestionWindowPackets, max(4*b.mtu, b.cwnd))
}

// Gradually remove loss compensation as the WAN queue builds up.
func (b *BBRSender) queueGain(gain float64) float64 {
	if b.mode != probeBW || b.minRTT < 80*time.Millisecond {
		return gain
	}
	excess := b.rtt.SmoothedRTT() - b.minRTT
	if excess > b.minRTT/4 {
		return min(gain, .98)
	}
	if excess > b.minRTT/8 && b.loss >= .04 {
		return min(gain, 1.12-.14*float64(excess-b.minRTT/8)/float64(b.minRTT/8))
	}
	return gain
}

func (b *BBRSender) OnCongestionEvent(pn protocol.PacketNumber, n, in protocol.ByteCount) {
	if n > 0 {
		delete(b.marks, pn)
		b.lost += n
		if b.trace != nil {
			b.trace.lost += int64(n)
		}
	}
	if b.mode == probeRTT {
		if n == 0 || b.loss >= .16 || b.rtt.SmoothedRTT() > b.minRTT*3/2 {
			b.probeWindow = 4 * b.mtu
			b.cwnd = b.probeWindow
		}
		return
	}
	if !b.recovery {
		b.cut, b.recovery = b.last, true
	}
	// Loss already removes bytes from flight. Keep the model window
	// separate from packet conservation on congestion signals.
	if !b.constrained && (n == 0 || b.loss >= .16 || (b.minRTT > 0 && b.rtt.SmoothedRTT() > b.minRTT*3/2)) {
		b.constrained = true
		b.cwnd = max(4*b.mtu, min(b.cwnd, in)*7/8)
		b.pacing *= .875
	}
}
func (b *BBRSender) OnRetransmissionTimeout(retransmitted bool) {
	if retransmitted {
		b.mode = startup
		b.flat = 0
		b.full = 0
		b.acked, b.lost, b.loss = 0, 0, 0
		b.bw = 0
		b.rates = [10]float64{}
		b.lastDelivery = time.Time{}
		b.deliveryRate = 0
		b.cwnd = 4 * b.mtu
		b.recovery, b.constrained = false, false
		b.pacing = float64(b.cwnd) / max(.1, b.minRTT.Seconds())
	}
}
