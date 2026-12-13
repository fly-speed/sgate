package congestion

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDeliveryPacing(t *testing.T) {
	var d deliveryPacing
	t0 := time.Now()
	sample := func() {
		d.ack(t0, 120000, 1200, 8*time.Millisecond)
		t0 = t0.Add(500 * time.Millisecond)
	}
	sample()
	sample()
	require.Zero(t, d.limit)
	d.lost = 9000
	sample()
	require.Equal(t, Bandwidth(1920000), d.limit)
	sample()
	require.Greater(t, d.limit, Bandwidth(1920000))
	for range 9 {
		sample()
	}
	require.Zero(t, d.limit)
	d.lost = 9000
	sample()
	require.NotZero(t, d.limit)
	t0 = t0.Add(2 * time.Second)
	sample()
	require.Zero(t, d.limit)
}
func TestDeliveryPacingIsolation(t *testing.T) {
	for _, cubic := range []bool{false, true} {
		for _, rtt := range []time.Duration{8 * time.Millisecond, 40 * time.Millisecond} {
			s := newTestCubicSender(cubic)
			s.rttStats.UpdateRTT(rtt, 0)
			c := s.sender
			now := time.Now()
			c.OnPacketAcked(1, 1200, 0, now)
			c.OnCongestionEvent(2, 9000, 120000)
			c.OnPacketAcked(3, 120000, 0, now.Add(500*time.Millisecond))
			require.Equal(t, cubic && rtt < 20*time.Millisecond, c.delivery.limit != 0)
			c.OnConnectionMigration()
			require.Zero(t, c.delivery)
		}
	}
}

func TestDeliveryBatchCredit(t *testing.T) {
	s := newTestCubicSender(true)
	s.rttStats.UpdateRTT(8*time.Millisecond, 0)
	c := s.sender
	now := time.Now()
	c.delivery.limit = 3200000
	c.pacer.budgetAtLastSent = 0
	c.pacer.lastSentTime = now
	first := c.pacer.TimeUntilSend()
	batch := c.TimeUntilSend(0)
	require.True(t, batch.After(first))
	require.LessOrEqual(t, batch.Sub(first), 8*time.Millisecond)
	require.False(t, c.HasPacingBudget(first))
	require.True(t, c.HasPacingBudget(batch))
	c.OnPacketSent(batch, 0, 1, c.maxDatagramSize, true)
	require.True(t, c.HasPacingBudget(batch))
	require.True(t, c.TimeUntilSend(0).IsZero())
}
