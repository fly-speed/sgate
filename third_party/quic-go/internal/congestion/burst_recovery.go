package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Remember one recently delivered bandwidth-delay product, not the
// potentially much larger, application-limited pre-loss congestion window.
type burstRecovery struct {
	start, sample, firstLoss, lastLoss time.Time
	delivered, bdp, lost               protocol.ByteCount
	// Retain a separate, expiring delivery estimate across clusters of
	// losses. A short clean interval between clusters can otherwise replace
	// the last healthy estimate with a tiny post-cutback sample.
	healthyAt, clusterStart, clusterEnd time.Time
	healthyBDP, clusterBytes            protocol.ByteCount
}

func (b *burstRecovery) loss(now time.Time, size protocol.ByteCount) {
	if size == 0 { // ECN signal: yield to congestion control.
		*b = burstRecovery{}
		return
	}
	if !b.healthyAt.IsZero() {
		if b.clusterStart.IsZero() || now.Sub(b.clusterEnd) > time.Second {
			b.clusterStart = now
			b.clusterBytes = 0
		}
		b.clusterEnd = now
		b.clusterBytes += size
	}
	if b.firstLoss.IsZero() {
		b.firstLoss = now
	}
	b.lastLoss = now
	b.lost += size
	b.start = time.Time{}
	b.delivered = 0
}

// Called only by CUBIC. After a short burst, wait at least two quiet RTTs before
// allowing bounded ACK-clocked growth. Persistent congestion, stale samples,
// a migration or a timeout must not resurrect an old window.
func (b *burstRecovery) ack(now time.Time, n, mtu protocol.ByteCount, base, srtt time.Duration) protocol.ByteCount {
	if base < 20*time.Millisecond || srtt <= 0 {
		return 0
	}
	var target protocol.ByteCount
	if !b.clusterEnd.IsZero() && now.Sub(b.clusterEnd) > time.Second {
		b.clusterStart, b.clusterEnd = time.Time{}, time.Time{}
		b.clusterBytes = 0
	}
	if !b.clusterStart.IsZero() && b.clusterEnd.Sub(b.clusterStart) > 600*time.Millisecond &&
		b.clusterBytes >= 12*mtu && b.healthyBDP >= 24*mtu && now.Sub(b.healthyAt) <= 4*time.Second {
		// Wait for five clean RTTs. Probe only part of proven capacity
		// and never extend the lifetime of a stale pre-loss estimate.
		if now.Sub(b.clusterEnd) < 5*srtt || srtt > base+base/4 {
			return 0
		}
		// After another three quiet rounds on a drained path, let
		// ACK-clocked growth approach the last healthy delivery rate.
		// A fresh loss restarts both gates; never restore a whole cwnd.
		if now.Sub(b.clusterEnd) >= 8*srtt && srtt <= base+base/6 {
			return b.healthyBDP * 7 / 8
		}
		return min(32*mtu, b.healthyBDP*2/3)
	}
	if !b.lastLoss.IsZero() {
		gap := now.Sub(b.lastLoss)
		if gap < 3*srtt {
			// A full-rate WAN sample and a short loss train allow an earlier
			// probe. Require a drained path and keep the probe below delivered
			// BDP. Never credit bytes without ACKs or bypass CUBIC recovery.
			if gap >= 2*srtt && gap <= time.Second && srtt <= base+base/6 &&
				b.bdp >= 24*mtu && b.lost >= 3*mtu && b.lastLoss.Sub(b.firstLoss) <= 4*base &&
				now.Sub(b.sample) <= time.Second {
				return b.bdp * 7 / 8
			}
			// Probe only half the last delivered BDP after 2.5 quiet
			// RTTs. A rising RTT or a prolonged loss episode suppresses
			// this early step. The sender still requires ACK clocking.
			if gap >= 2*srtt+srtt/2 && gap <= time.Second && srtt <= base+base/8 &&
				b.lost >= 3*mtu && b.lastLoss.Sub(b.firstLoss) <= 600*time.Millisecond &&
				now.Sub(b.sample) <= 2*time.Second {
				return b.bdp / 2
			}
			return 0
		}
		if now.Sub(b.sample) > 2*time.Second || b.lastLoss.Sub(b.firstLoss) > 600*time.Millisecond || gap > time.Second {
			*b = burstRecovery{}
		} else if b.lost >= 3*mtu && srtt <= base+base/3 {
			// Keep collecting delivery samples during a healthy recovery.
			// Otherwise each new burst can be judged against a stale
			// sample for up to a second after the last loss.
			target = b.bdp
		} else if b.lost >= 3*mtu && gap <= 6*srtt {
			// A delayed ACK train can leave smoothed RTT elevated at
			// the first eligible ACK. Give it a few more rounds to
			// drain, without relaxing the sample age or loss limits.
			if gap >= 4*srtt && srtt <= base+base/2 && b.bdp >= 24*mtu {
				return 3 * b.bdp / 4
			}
			return 0
		} else {
			*b = burstRecovery{}
		}
	}
	elapsed := now.Sub(b.start)
	if b.start.IsZero() || elapsed > time.Second {
		b.start = now
		b.delivered = 0
		return target
	}
	b.delivered += n
	if elapsed >= max(250*time.Millisecond, 4*base) {
		if srtt <= base+base/3 {
			b.bdp = min(48*mtu, protocol.ByteCount(int64(b.delivered)*int64(base)/int64(elapsed)))
			b.sample = now
			if b.clusterEnd.IsZero() && b.bdp >= 24*mtu {
				b.healthyAt, b.healthyBDP = now, b.bdp
			}
			b.firstLoss, b.lastLoss, b.lost = time.Time{}, time.Time{}, 0
		}
		b.start = now
		b.delivered = 0
	}
	return target
}
