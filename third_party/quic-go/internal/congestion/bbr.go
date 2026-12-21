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
	rtt                        *utils.RTTStats
	pace                       *pacer
	mtu, cwnd, saved           protocol.ByteCount
	mode                       bbrMode
	marks                      map[protocol.PacketNumber]deliveryMark
	delivered, roundEnd        int64
	lastAck, firstSent         time.Time
	minRTT                     time.Duration
	stamp, phaseAt, probeUntil time.Time
	rates                      [10]float64
	round, phase, flat         int
	bw, full, pacing           float64
	last, cut                  protocol.PacketNumber
	recovery, probeRound, idle bool
}

func NewBBRSender(rtt *utils.RTTStats, mtu protocol.ByteCount) *BBRSender {
	b := &BBRSender{mtu: mtu, cwnd: initialCongestionWindow * mtu, rtt: rtt, marks: make(map[protocol.PacketNumber]deliveryMark)}
	b.pacing = float64(b.cwnd) * highGain / 0.1
	b.pace = &pacer{burstPackets: 10, maxDatagramSize: mtu, adjustedBandwidth: func() uint64 { return uint64(max(1., b.pacing)) }}
	return b
}
func (b *BBRSender) TimeUntilSend(protocol.ByteCount) time.Time { return b.pace.TimeUntilSend() }
func (b *BBRSender) HasPacingBudget(t time.Time) bool           { return b.pace.Budget(t) >= b.mtu }
func (b *BBRSender) CanSend(n protocol.ByteCount) bool          { return n < b.cwnd }
func (b *BBRSender) InSlowStart() bool                          { return b.mode == startup }
func (b *BBRSender) InRecovery() bool                           { return b.recovery }
func (b *BBRSender) GetCongestionWindow() protocol.ByteCount    { return b.cwnd }
func (b *BBRSender) MaybeExitSlowStart()                        {}
func (b *BBRSender) SetMaxDatagramSize(n protocol.ByteCount) {
	b.mtu = n
	b.pace.SetMaxDatagramSize(n)
	b.cwnd = max(b.cwnd, 4*n)
}
func (b *BBRSender) OnPacketSent(now time.Time, in protocol.ByteCount, pn protocol.PacketNumber, n protocol.ByteCount, ack bool) {
	b.pace.SentPacket(now, n)
	if !ack {
		return
	}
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
	b.lastAck = now
	if m.sentAt.After(b.firstSent) {
		b.firstSent = m.sentAt
	}
	round := m.delivered >= b.roundEnd
	if round {
		b.roundEnd = b.delivered
		b.round = (b.round + 1) % len(b.rates)
		b.rates[b.round] = 0
		b.bw = 0
		for _, v := range b.rates {
			b.bw = max(b.bw, v)
		}
	}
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
	if r > 0 && (b.minRTT == 0 || r < b.minRTT || expired) {
		b.minRTT = r
		b.stamp = now
	}
	if b.minRTT <= 0 || b.bw <= 0 {
		return
	}
	if b.recovery && pn > b.cut {
		b.recovery = false
	}
	if b.mode == startup && round && !m.limited {
		if b.bw >= 1.25*b.full {
			b.full = b.bw
			b.flat = 0
		} else {
			b.flat++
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
		b.saved = b.cwnd
		b.mode = probeRTT
		b.probeUntil = time.Time{}
	}
	b.idle = false
	if b.mode == probeRTT {
		b.cwnd = 4 * b.mtu
		if b.probeUntil.IsZero() && in <= 5*b.mtu {
			b.probeUntil = now.Add(200 * time.Millisecond)
			b.probeRound = false
			b.roundEnd = b.delivered
		} else if !b.probeUntil.IsZero() {
			b.probeRound = b.probeRound || round
			if b.probeRound && !now.Before(b.probeUntil) {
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
	case drain:
		gain = 1 / highGain
	case probeBW:
		if now.Sub(b.phaseAt) >= b.minRTT {
			b.phase = (b.phase + 1) % 8
			b.phaseAt = now
		}
		gain = [8]float64{1.25, .75, 1, 1, 1, 1, 1, 1}[b.phase]
	}
	rate := gain * b.bw
	if b.mode == startup {
		rate = max(b.pacing, rate)
	}
	b.pacing = min(rate, 1e10)
	target := protocol.ByteCount(cgain*bdp) + 3*b.mtu
	if b.recovery {
		b.cwnd = max(b.cwnd, in)
	} else if b.mode != startup || b.cwnd < target {
		b.cwnd = min(b.cwnd+n, target)
	}
	b.cwnd = min(b.mtu*protocol.MaxCongestionWindowPackets, max(4*b.mtu, b.cwnd))
}
func (b *BBRSender) OnCongestionEvent(pn protocol.PacketNumber, n, in protocol.ByteCount) {
	delete(b.marks, pn)
	if b.mode == probeRTT {
		return
	}
	if !b.recovery {
		b.cut = b.last
		b.recovery = true
		b.cwnd = min(b.cwnd, in)
		if n == 0 {
			b.cwnd = b.cwnd * 7 / 8
			b.pacing *= .875
		}
	}
	b.cwnd = max(4*b.mtu, b.cwnd-n)
}
func (b *BBRSender) OnRetransmissionTimeout(retransmitted bool) {
	if retransmitted {
		b.mode = startup
		b.flat = 0
		b.full = 0
		b.bw = 0
		b.rates = [10]float64{}
		b.cwnd = 4 * b.mtu
		b.recovery = false
		b.pacing = float64(b.cwnd) / max(.1, b.minRTT.Seconds())
	}
}
