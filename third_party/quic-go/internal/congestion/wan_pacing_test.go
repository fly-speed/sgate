package congestion

import (
	"testing"
	"time"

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
	require.EqualValues(t, 1230000, c.pacer.adjustedBandwidth())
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
