package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestWANPacing(t *testing.T) {
	now := time.Now()
	var w wanPacing
	const base = 40 * time.Millisecond
	w.ack(now, 1200, base)
	w.ack(now.Add(500*time.Millisecond), 160000, base)
	require.Zero(t, w.rate)
	w.ack(now.Add(time.Second), 600000, base)
	require.Zero(t, w.rate)
	w.ack(now.Add(1500*time.Millisecond), 600000, base)
	require.Equal(t, 1200000*BytesPerSecond, w.rate)
	w.ack(now.Add(2*time.Second), 2000000, base)
	require.Equal(t, 1350000*BytesPerSecond, w.rate)
	w.ack(now.Add(2500*time.Millisecond), 300000, base)
	require.Zero(t, w.rate)
	w.ack(now.Add(3*time.Second), 500000, base)
	require.Zero(t, w.rate)
	w.ack(now.Add(3500*time.Millisecond), 600000, base)
	require.NotZero(t, w.rate)
	w.ack(now.Add(5*time.Second), 1200, base)
	require.Zero(t, w.rate)
	for _, cubic := range []bool{true, false} {
		s := newTestCubicSender(cubic)
		s.rttStats.UpdateRTT(base, 0)
		c := s.sender
		c.OnPacketAcked(1, 1200, 0, now)
		c.OnPacketAcked(2, 600000, 0, now.Add(500*time.Millisecond))
		c.OnPacketAcked(3, 600000, 0, now.Add(time.Second))
		require.Equal(t, cubic, c.wan.rate != 0)
		c.OnConnectionMigration()
		require.Zero(t, c.wan)
	}
}

func TestWANDeliveryBudget(t *testing.T) {
	s := newTestCubicSender(true)
	s.rttStats.UpdateRTT(40*time.Millisecond, 0)
	c := s.sender
	c.congestionWindow = 100 * c.maxDatagramSize
	c.slowStartThreshold = c.congestionWindow
	c.wan.rate = 1200000 * BytesPerSecond
	c.pacer.lastSentTime = time.Now()
	c.pacer.budgetAtLastSent = 0
	require.EqualValues(t, 1215000, c.pacer.adjustedBandwidth())
	require.LessOrEqual(t, c.TimeUntilSend(0).Sub(c.pacer.TimeUntilSend()), 9*time.Millisecond)
	require.True(t, c.HasPacingBudget(c.TimeUntilSend(0)))
	c.OnRetransmissionTimeout(true)
	require.Zero(t, c.wan)
}

func TestWANStartupPaceAndBurst(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	const base = 40 * time.Millisecond
	s.rttStats.UpdateRTT(base, 0)
	now := time.Now()
	c.congestionWindow = 300000
	c.wan.startup(now, 1200, base)
	c.wan.startup(now.Add(2*base), 80000, base)
	require.EqualValues(t, 1500000, c.pacer.adjustedBandwidth())
	c.slowStartThreshold = c.congestionWindow
	require.Greater(t, c.pacer.adjustedBandwidth(), uint64(1500000))
	c.OnPacketSent(now, 0, 1, 1000, true)
	require.EqualValues(t, 12, c.pacer.burstPackets)
	c.largestAckedPacketNumber, c.largestSentAtLastCutback = 1, 2
	c.OnPacketSent(now, 0, 2, 1000, true)
	require.EqualValues(t, 4, c.pacer.burstPackets)
	c.OnConnectionMigration()
	require.Zero(t, c.wan)
}

func TestWANSlowStartDrainsBurst(t *testing.T) {
	for _, cubic := range []bool{false, true} {
		s := newTestCubicSender(cubic)
		c := s.sender
		s.rttStats.UpdateRTT(42*time.Millisecond, 0)
		cw := 64 * c.maxDatagramSize
		c.congestionWindow = cw
		c.OnPacketAcked(1, 1200, cw, time.Now())
		if !cubic {
			require.Equal(t, cw+c.maxDatagramSize, c.congestionWindow)
			continue
		}
		require.Equal(t, cw+150, c.congestionWindow)
		s.rttStats.UpdateRTT(150*time.Millisecond, 0)
		c.OnPacketAcked(2, 1200, cw+150, time.Now())
		require.False(t, c.InSlowStart())
		require.Equal(t, cw+150, c.congestionWindow)
	}
}

func TestWANIsolatedDip(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	const base = 42 * time.Millisecond
	s.rttStats.UpdateRTT(base, 0)
	s.clock.Advance(time.Hour)
	now := s.clock.Now()
	c.wan = wanPacing{rate: 1200000 * BytesPerSecond, start: now, first: 1200000 * BytesPerSecond}
	c.OnCongestionEvent(1, 1200, 12000)
	c.wan.ack(now.Add(500*time.Millisecond), 500000, base)
	require.Equal(t, 1200000*BytesPerSecond, c.wan.rate)
	s.clock.Advance(500 * time.Millisecond)
	c.OnCongestionEvent(2, 1200, 12000)
	c.wan.ack(now.Add(time.Second), 500000, base)
	require.Equal(t, 1150000*BytesPerSecond, c.wan.rate)
	c.wan.skipDip = true
	c.OnCongestionEvent(3, 0, 12000)
	require.False(t, c.wan.skipDip)
}

func TestWANCompressedSecondInterval(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	const base = 40 * time.Millisecond
	s.rttStats.UpdateRTT(base, 0)
	c.congestionWindow = 200 * c.maxDatagramSize
	now := time.Now()
	c.wan.ack(now, 1200, base)
	c.wan.ack(now.Add(time.Second/2), 600000, base)
	require.EqualValues(t, 1350000, c.pacer.adjustedBandwidth())
	c.wan.ack(now.Add(time.Second), 1200000, base)
	require.Equal(t, 1500000*BytesPerSecond, c.wan.rate)
	c.wan.ack(now.Add(2*time.Second), 1000, base)
	require.Zero(t, c.wan.first)
	require.Zero(t, c.wan.rate)
}

func TestGSOBudgetSameInstant(t *testing.T) {
	calls := 0
	p := newPacer(func() Bandwidth { calls++; return 1000000 * BytesPerSecond })
	now := time.Now()
	p.SentPacket(now, initialMaxDatagramSize)
	calls = 0
	p.SentPacket(now, initialMaxDatagramSize)
	require.Equal(t, 8*initialMaxDatagramSize, p.Budget(now))
	require.Zero(t, calls)
	p.burstPackets = 4
	require.Equal(t, 4*initialMaxDatagramSize, p.Budget(now))
}

func TestWANLimitedRecoveryPace(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(40*time.Millisecond, 0)
	c.congestionWindow = 150 * c.maxDatagramSize
	c.slowStartThreshold = c.congestionWindow
	now := time.Now()
	c.wan = wanPacing{start: now, peakAt: now, peak: 1400000 * BytesPerSecond, rate: 1000000 * BytesPerSecond}
	require.EqualValues(t, 1100000, c.pacer.adjustedBandwidth())
	c.wan.peak = 1050000 * BytesPerSecond
	require.EqualValues(t, 1050000, c.pacer.adjustedBandwidth())
	c.wan.start = now.Add(5 * time.Second)
	require.EqualValues(t, 1012500, c.pacer.adjustedBandwidth())
}

func TestWANRateCatchupRequiresDelivery(t *testing.T) {
	now := time.Now()
	const base = 45 * time.Millisecond
	for _, tc := range []struct{ sample, want int64 }{{1000000, 1000000}, {1080000, 1040000}, {2000000, 1050000}, {900000, 975000}} {
		w := wanPacing{start: now, peakAt: now, first: 1000000 * BytesPerSecond, rate: 1000000 * BytesPerSecond, peak: 1250000 * BytesPerSecond}
		w.ack(now.Add(500*time.Millisecond), protocol.ByteCount(tc.sample/2), base)
		require.EqualValues(t, tc.want, int64(w.rate/BytesPerSecond))
	}
}
