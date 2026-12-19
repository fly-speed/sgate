package congestion

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWANBatchBudget(t *testing.T) {
	for _, cubic := range []bool{true, false} {
		s := newTestCubicSender(cubic)
		c := s.sender
		s.rttStats.UpdateRTT(60*time.Millisecond, 0)
		mtu := c.maxDatagramSize
		c.congestionWindow = 20 * mtu
		c.pacer.lastSentTime = time.Now()
		c.pacer.budgetAtLastSent = 0
		require.Equal(t, mtu, c.pacingTarget())
		c.slowStartThreshold = c.congestionWindow
		require.Equal(t, cubic, c.batchWAN())
		if !cubic {
			continue
		}
		single := c.pacer.TimeUntilSend()
		next := c.TimeUntilSend(0)
		require.True(t, next.After(single))
		require.LessOrEqual(t, next.Sub(single), 7*time.Millisecond)
		require.True(t, c.HasPacingBudget(next))
		c.OnPacketSent(next, 0, 1, mtu, true)
		require.EqualValues(t, 7, c.pacer.burstPackets)
		c.largestAckedPacketNumber, c.largestSentAtLastCutback = 1, 2
		require.False(t, c.batchWAN())
		c.congestionWindow = 5 * mtu
		c.largestAckedPacketNumber = 3
		require.False(t, c.batchWAN())
	}
}

func TestWANLargeBatchBound(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(50*time.Millisecond, 0)
	mtu := c.maxDatagramSize
	c.congestionWindow = 64 * mtu
	c.slowStartThreshold = c.congestionWindow
	c.pacer.lastSentTime = time.Now()
	c.pacer.budgetAtLastSent = 0
	require.Greater(t, c.pacingTarget(), mtu)
	require.LessOrEqual(t, c.TimeUntilSend(0).Sub(c.pacer.TimeUntilSend()), 5*time.Millisecond)
	c.pacer.budgetAtLastSent = mtu
	require.Equal(t, mtu, c.pacingTarget())
	c.pacer.budgetAtLastSent = 0
	c.largestAckedPacketNumber, c.largestSentAtLastCutback = 2, 3
	require.Equal(t, mtu, c.pacingTarget())
}

func TestWANPacedBatchAfterCutback(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(42*time.Millisecond, 0)
	mtu := c.maxDatagramSize
	c.congestionWindow = 36 * mtu
	c.slowStartThreshold = c.congestionWindow
	c.pacer.lastSentTime = time.Now()
	c.pacer.budgetAtLastSent = 0
	c.wan.rate = 1200000 * BytesPerSecond
	require.Greater(t, c.pacingTarget(), 3*mtu)
	require.LessOrEqual(t, c.pacingTarget(), 5*mtu)
	require.LessOrEqual(t, c.TimeUntilSend(0).Sub(c.pacer.TimeUntilSend()), 5*time.Millisecond)
	c.largestAckedPacketNumber, c.largestSentAtLastCutback = 1, 2
	require.Equal(t, mtu, c.pacingTarget())
}

func TestWANBatchDrainsAfterLoss(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	mtu := c.maxDatagramSize
	c.congestionWindow = 72 * mtu
	c.slowStartThreshold = c.congestionWindow
	c.wan.rate = 1300000 * BytesPerSecond
	now := time.Now()
	c.OnPacketSent(now, 0, 1, mtu, true)
	c.pacer.budgetAtLastSent = 0
	require.Greater(t, c.pacingTarget(), 8*mtu)
	require.LessOrEqual(t, c.pacingTarget(), c.pacer.maxBurstSize())
	require.True(t, c.HasPacingBudget(c.TimeUntilSend(0)))
	c.burst.loss(now, mtu)
	require.LessOrEqual(t, c.pacingTarget(), 6*mtu)
	require.True(t, c.HasPacingBudget(c.TimeUntilSend(0)))
}

func TestWANRecoveryExitCanSpendCurrentBucket(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	mtu := c.maxDatagramSize
	c.congestionWindow = 72 * mtu
	c.slowStartThreshold = c.congestionWindow
	c.wan.rate = 1300000 * BytesPerSecond
	c.largestAckedPacketNumber, c.largestSentAtLastCutback = 1, 3
	now := time.Now()
	c.OnPacketSent(now, 0, 4, mtu, true)
	require.EqualValues(t, 4, c.pacer.burstPackets)
	c.pacer.budgetAtLastSent = 0
	c.largestAckedPacketNumber = 4
	require.Greater(t, c.desiredBatch(), 4*mtu)
	require.Equal(t, 4*mtu, c.pacingTarget())
	require.True(t, c.HasPacingBudget(c.TimeUntilSend(0)))
}

func TestWANBatchQuietRecovery(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	now := time.Now()
	require.EqualValues(t, 12, c.wanBatchCap(now))
	c.burst.loss(now, c.maxDatagramSize)
	require.EqualValues(t, 6, c.wanBatchCap(now.Add(450*time.Millisecond)))
	require.EqualValues(t, 8, c.wanBatchCap(now.Add(time.Second)))
	s.rttStats.UpdateRTT(300*time.Millisecond, 0)
	require.EqualValues(t, 6, c.wanBatchCap(now.Add(3*time.Second)))
}

func TestWANEstablishedStartupBatch(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	mtu := c.maxDatagramSize
	c.congestionWindow = 70 * mtu
	c.pacer.budgetAtLastSent = 0
	c.pacer.lastSentTime = time.Now()
	c.wan.ramp = 1200000 * BytesPerSecond
	require.Equal(t, mtu, c.pacingTarget())
	c.wan.rate = c.wan.ramp
	require.Greater(t, c.pacingTarget(), mtu)
	require.LessOrEqual(t, c.pacingTarget(), 6*mtu)
	require.True(t, c.HasPacingBudget(c.TimeUntilSend(0)))
	c.largestAckedPacketNumber, c.largestSentAtLastCutback = 1, 2
	require.Equal(t, mtu, c.pacingTarget())
}

func TestWANBatchKeepsHeadroomAfterNewSample(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	mtu := c.maxDatagramSize
	c.congestionWindow = 100 * mtu
	c.slowStartThreshold = c.congestionWindow
	c.wan.rate = 1600000 * BytesPerSecond
	now := time.Now()
	c.burst.clusterEnd = now
	for _, tc := range []struct {
		gap time.Duration
		cap int64
	}{{400 * time.Millisecond, 6}, {700 * time.Millisecond, 8}} {
		c.OnPacketSent(now.Add(tc.gap), 0, 1, mtu, true)
		c.pacer.budgetAtLastSent = 0
		require.EqualValues(t, tc.cap, c.pacer.burstPackets)
		require.EqualValues(t, (tc.cap-1)*int64(mtu), c.pacingTarget())
		require.True(t, c.HasPacingBudget(c.TimeUntilSend(0)))
	}
}

func TestWANQueueWithoutLoss(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	c.congestionWindow = 72 * c.maxDatagramSize
	c.slowStartThreshold = c.congestionWindow
	c.wan.rate = 1200000 * BytesPerSecond
	c.pacer.budgetAtLastSent = 0
	now := time.Now()
	c.pacer.lastSentTime = now
	require.LessOrEqual(t, c.TimeUntilSend(0).Sub(c.pacer.TimeUntilSend()), 9*time.Millisecond)
	s.rttStats.UpdateRTT(160*time.Millisecond, 0)
	require.False(t, c.wanQueueInflated())
	s.rttStats.UpdateRTT(160*time.Millisecond, 0)
	require.True(t, c.wanQueueInflated())
	require.EqualValues(t, 6, c.wanBatchCap(now))
	require.LessOrEqual(t, c.desiredBatch(), 5*c.maxDatagramSize)
	c.wan.rate = 0
	require.Less(t, c.pacer.adjustedBandwidth(), uint64(c.BandwidthEstimate()/BytesPerSecond))
	for i := 0; i < 16; i++ {
		s.rttStats.UpdateRTT(45*time.Millisecond, 0)
	}
	require.False(t, c.wanQueueInflated())
	require.EqualValues(t, 12, c.wanBatchCap(now))
}

func TestDelayedWindowRecoveryAlpha(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	now := time.Now()
	mtu := c.maxDatagramSize
	c.congestionWindow = 8 * mtu
	s.rttStats.UpdateRTT(60*time.Millisecond, 0)
	normal := c.cubic.alpha()
	require.Equal(t, normal, c.recoveryAlpha(8*mtu, now))
	c.burst.lastLoss = now
	require.Equal(t, normal, c.recoveryAlpha(8*mtu, now))
	for i := 0; i < 40; i++ {
		s.rttStats.UpdateRTT(220*time.Millisecond, 0)
	}
	require.Equal(t, float32(1), c.recoveryAlpha(8*mtu, now))
	require.Equal(t, normal, c.recoveryAlpha(6*mtu, now))
	require.Equal(t, normal, c.recoveryAlpha(8*mtu, now.Add(time.Second)))
	require.Equal(t, normal, c.recoveryAlpha(8*mtu, now.Add(-time.Millisecond)))
	c.congestionWindow = 12 * mtu
	require.Equal(t, normal, c.recoveryAlpha(12*mtu, now))
	c.congestionWindow = 8 * mtu
	s.rttStats.UpdateRTT(280*time.Millisecond, 0)
	require.Equal(t, normal, c.recoveryAlpha(8*mtu, now))
}
