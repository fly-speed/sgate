package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"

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

func TestBurstRecoveryFastWANProbe(t *testing.T) {
	const base = 42 * time.Millisecond
	now := time.Now()
	b := burstRecovery{sample: now.Add(-300 * time.Millisecond), bdp: 48000}
	b.loss(now, 6000)
	probe := func(x burstRecovery, gap, rtt time.Duration) int64 {
		return int64(x.ack(now.Add(gap), 1200, 1200, base, rtt))
	}
	require.Zero(t, probe(b, 2*base-time.Nanosecond, base))
	require.EqualValues(t, 42000, probe(b, 2*base, base))
	require.EqualValues(t, 48000, probe(b, 3*base, base))
	require.Zero(t, probe(b, 2*base+20*time.Millisecond, base+10*time.Millisecond))
	stale := b
	stale.sample = now.Add(-time.Second)
	require.Zero(t, probe(stale, 2*base, base))
	repeated := b
	repeated.loss(now.Add(5*base), 5000)
	require.Zero(t, probe(repeated, 7*base, base))
	b.loss(now, 0)
	require.Zero(t, probe(b, 2*base, base))
}

// Replay eight lost packets from a single window followed by a steady ACK
// train. The sender must still cut back, then regain 84% of the measured
// BDP before the third quiet RTT. Normal CUBIC growth can exceed the probe floor.
func TestWANBurstACKReplay(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.clock.Advance(time.Hour)
	now := s.clock.Now()
	const rtt = 42 * time.Millisecond
	s.rttStats.UpdateRTT(rtt, 0)
	c.burst = burstRecovery{sample: now.Add(-300 * time.Millisecond), bdp: 50000}
	c.congestionWindow = 48000
	c.slowStartThreshold = 48000
	c.largestSentPacketNumber = 100
	for pn := protocol.PacketNumber(90); pn < 98; pn++ {
		c.OnCongestionEvent(pn, 1200, 48000)
	}
	require.EqualValues(t, 33600, c.congestionWindow)
	for pn := protocol.PacketNumber(101); pn <= 183; pn++ {
		s.clock.Advance(1500 * time.Microsecond)
		before := c.congestionWindow
		c.OnPacketAcked(pn, 1200, 48000, s.clock.Now())
		require.GreaterOrEqual(t, c.congestionWindow, before)
		if s.clock.Now().Sub(now) < 2*rtt {
			require.Less(t, c.congestionWindow, protocol.ByteCount(42000))
		}
	}
	require.GreaterOrEqual(t, c.congestionWindow, protocol.ByteCount(42000))
}

func TestClusterRecoveryAfterDeepCutback(t *testing.T) {
	const base = 42 * time.Millisecond
	t0 := time.Now()
	var b burstRecovery
	for i := 0; i <= 6; i++ {
		b.ack(t0.Add(time.Duration(i)*base), 51000, 1200, base, base)
	}
	require.EqualValues(t, 51000, b.healthyBDP)
	for i := 1; i <= 5; i++ {
		now := t0.Add(time.Duration(i) * 500 * time.Millisecond)
		b.loss(now, 18000)
		require.Zero(t, b.ack(now.Add(base), 1200, 1200, base, base))
	}
	last := b.clusterEnd
	require.Zero(t, b.ack(last.Add(5*base-time.Nanosecond), 1200, 1200, base, base))
	require.Zero(t, b.ack(last.Add(300*time.Millisecond), 1200, 1200, base, 55*time.Millisecond))
	require.EqualValues(t, 34000, b.ack(last.Add(310*time.Millisecond), 1200, 1200, base, base))
	probe := b
	require.EqualValues(t, 44625, probe.ack(last.Add(8*base), 1200, 1200, base, base))
	require.EqualValues(t, 34000, probe.ack(last.Add(10*base), 1200, 1200, base, 51*time.Millisecond))
	x := b
	x.loss(last.Add(320*time.Millisecond), 1200)
	require.Zero(t, x.ack(last.Add(400*time.Millisecond), 1200, 1200, base, base))
	x.loss(last.Add(410*time.Millisecond), 0)
	require.Zero(t, x.healthyBDP)
	require.Zero(t, b.ack(last.Add(2*time.Second), 1200, 1200, base, base))
}

// Simulate nine loss epochs over two seconds, then deliver a window of
// ACKs per round. The window must stay reduced until the path drains.
func TestClusterACKReplay(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.clock.Advance(time.Hour)
	const rtt = 42 * time.Millisecond
	s.rttStats.UpdateRTT(rtt, 0)
	for i := 0; i <= 6; i++ {
		c.burst.ack(s.clock.Now(), 50000, 1200, rtt, rtt)
		s.clock.Advance(rtt)
	}
	c.congestionWindow = 100000
	c.slowStartThreshold = 100000
	for i := 1; i <= 9; i++ {
		s.clock.Advance(250 * time.Millisecond)
		c.largestSentPacketNumber = protocol.PacketNumber(10 * i)
		for j := 0; j < 8; j++ {
			c.OnCongestionEvent(protocol.PacketNumber(10*i-j), 1200, c.congestionWindow)
		}
	}
	require.Less(t, c.congestionWindow, protocol.ByteCount(5000))
	for round := 1; round <= 15; round++ {
		n := int(c.congestionWindow / 1200)
		for j := 0; j < n; j++ {
			s.clock.Advance(rtt / time.Duration(n))
			c.OnPacketAcked(protocol.PacketNumber(100+100*round+j), 1200, c.congestionWindow, s.clock.Now())
		}
		if round < 5 {
			require.Less(t, c.congestionWindow, protocol.ByteCount(12000))
		}
	}
	require.GreaterOrEqual(t, c.congestionWindow, protocol.ByteCount(32000))
}

func TestWANDeepCutbackGrowth(t *testing.T) {
	for _, tc := range []struct{ window, expected protocol.ByteCount }{{7200, 7800}, {30000, 30300}} {
		s := newTestCubicSender(true)
		c := s.sender
		now := time.Now()
		s.rttStats.UpdateRTT(45*time.Millisecond, 0)
		c.burst = burstRecovery{sample: now, firstLoss: now, lastLoss: now, bdp: 54000, lost: 48000}
		c.congestionWindow, c.slowStartThreshold = tc.window, tc.window
		c.OnPacketAcked(10, 1200, tc.window, now.Add(160*time.Millisecond))
		require.Equal(t, tc.expected, c.congestionWindow)
	}
}

// Model a window-limited transfer after a severe WAN loss burst. Each
// clean RTT acknowledges only the window available at its start.
func TestWANDeepCutbackReplay(t *testing.T) {
	s := newTestCubicSender(true)
	c := s.sender
	s.clock.Advance(time.Hour)
	now := s.clock.Now()
	const rtt = 46 * time.Millisecond
	s.rttStats.UpdateRTT(rtt, 0)
	const bdp = 54000
	c.burst = burstRecovery{sample: now.Add(-100 * time.Millisecond), firstLoss: now.Add(-100 * time.Millisecond), lastLoss: now, bdp: bdp, lost: 44 * 1200}
	c.congestionWindow = 6895
	c.slowStartThreshold = c.congestionWindow
	pn := protocol.PacketNumber(101)
	for round := 1; round <= 7; round++ {
		s.clock.Advance(rtt)
		for budget := c.congestionWindow; budget > 0; {
			ack := min(protocol.ByteCount(1200), budget)
			c.OnPacketAcked(pn, ack, c.congestionWindow, s.clock.Now())
			pn++
			budget -= ack
		}
	}
	require.GreaterOrEqual(t, c.congestionWindow, protocol.ByteCount(bdp*9/10))
	require.LessOrEqual(t, c.congestionWindow, protocol.ByteCount(bdp))
}
