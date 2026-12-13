package congestion

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBurstRecoveryLimits(t *testing.T) {
	now := time.Now()
	const rtt = 50 * time.Millisecond
	var b burstRecovery
	for i := 0; i <= 5; i++ {
		b.ack(now.Add(time.Duration(i)*rtt), 20000, 1200, rtt, rtt)
	}
	t0 := now.Add(300 * time.Millisecond)
	b.loss(t0, 4000)
	require.Zero(t, b.ack(t0.Add(2*rtt), 1200, 1200, rtt, rtt))
	require.EqualValues(t, 20000, b.ack(t0.Add(3*rtt), 1200, 1200, rtt, rtt))
	for _, name := range []string{"persistent", "stale", "ecn", "inflated", "small", "lan"} {
		t.Run(name, func(t *testing.T) {
			x := b
			when, base, smoothed := t0.Add(400*time.Millisecond), rtt, rtt
			switch name {
			case "persistent":
				x.loss(t0.Add(700*time.Millisecond), 4000)
				when = t0.Add(time.Second)
			case "stale":
				when = t0.Add(3 * time.Second)
			case "ecn":
				x.loss(t0, 0)
			case "inflated":
				smoothed = 2 * rtt
			case "small":
				x.lost = 1200
			case "lan":
				base = time.Millisecond
			}
			require.Zero(t, x.ack(when, 1200, 1200, base, smoothed))
		})
	}
}
func TestBurstRecoveryClockedGrowth(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	now := time.Now()
	s.rttStats.UpdateRTT(50*time.Millisecond, 0)
	c.burst = burstRecovery{sample: now, firstLoss: now, lastLoss: now, bdp: 24000, lost: 6000}
	c.congestionWindow = 9000
	c.slowStartThreshold = 9000
	c.OnPacketAcked(10, 1200, 9000, now.Add(200*time.Millisecond))
	require.EqualValues(t, 9300, c.congestionWindow)
	c.OnConnectionMigration()
	require.Zero(t, c.burst)
}

func TestBurstRecoveryDoesNotBoostIdleOrRecoveringSender(t *testing.T) {
	for _, phase := range []string{"idle", "recovery", "timeout", "cap"} {
		t.Run(phase, func(t *testing.T) {
			s := newTestCubicSender(true)
			c := s.sender
			now := time.Now()
			s.rttStats.UpdateRTT(50*time.Millisecond, 0)
			c.burst = burstRecovery{sample: now, firstLoss: now, lastLoss: now, bdp: 24000, lost: 6000}
			c.congestionWindow, c.slowStartThreshold = 12000, 12000
			switch phase {
			case "timeout":
				c.OnRetransmissionTimeout(true)
				require.Zero(t, c.burst)
				return
			case "idle":
				c.OnPacketAcked(10, 1200, 1200, now.Add(200*time.Millisecond))
			case "recovery":
				c.largestSentAtLastCutback = 20
				c.OnPacketAcked(10, 1200, 12000, now.Add(200*time.Millisecond))
			case "cap":
				c.burst.bdp = 12100
				c.OnPacketAcked(10, 1200, 12000, now.Add(200*time.Millisecond))
				require.EqualValues(t, 12100, c.congestionWindow)
				return
			}
			require.EqualValues(t, 12000, c.congestionWindow)
		})
	}
}

func TestBurstEarlyBound(t *testing.T) {
	now := time.Now()
	const r = 60 * time.Millisecond
	b := burstRecovery{sample: now, firstLoss: now, lastLoss: now, lost: 5000, bdp: 18000}
	require.Zero(t, b.ack(now.Add(149*time.Millisecond), 1200, 1200, r, r))
	require.Zero(t, b.ack(now.Add(175*time.Millisecond), 1200, 1200, r, 69*time.Millisecond))
	require.EqualValues(t, 9000, b.ack(now.Add(175*time.Millisecond), 1200, 1200, r, r))
	require.EqualValues(t, 18000, b.ack(now.Add(180*time.Millisecond), 1200, 1200, r, r))
}

func TestBurstRecoveryWaitsForDelayedACKs(t *testing.T) {
	now := time.Now()
	const base = 40 * time.Millisecond
	const rtt = 60 * time.Millisecond
	b := burstRecovery{sample: now, firstLoss: now, lastLoss: now, lost: 5000, bdp: 40000}
	require.Zero(t, b.ack(now.Add(3*rtt), 1200, 1200, base, rtt))
	require.EqualValues(t, 30000, b.ack(now.Add(4*rtt), 1200, 1200, base, rtt))
	x := b
	require.EqualValues(t, 40000, x.ack(now.Add(5*rtt), 1200, 1200, base, base))
	x = b
	x.bdp = 16000
	require.Zero(t, x.ack(now.Add(5*rtt), 1200, 1200, base, rtt))
	require.Zero(t, b.ack(now.Add(5*rtt), 1200, 1200, base, rtt+time.Millisecond))
	require.Zero(t, b.ack(now.Add(7*rtt), 1200, 1200, base, rtt))
	require.Zero(t, b.bdp)
}

func TestBurstRecoveryRefreshesAfterCleanDelivery(t *testing.T) {
	now := time.Now()
	const r = 40 * time.Millisecond
	b := burstRecovery{sample: now, firstLoss: now, lastLoss: now, lost: 6000, bdp: 40000}
	for i := 3; i <= 10; i++ {
		require.EqualValues(t, 40000, b.ack(now.Add(time.Duration(i)*r), 30000, 1200, r, r))
	}
	require.True(t, b.lastLoss.IsZero())
	require.EqualValues(t, 30000, b.bdp)
	b.loss(now.Add(20*r), 5000)
	require.EqualValues(t, 30000, b.ack(now.Add(23*r), 1200, 1200, r, r))
}
