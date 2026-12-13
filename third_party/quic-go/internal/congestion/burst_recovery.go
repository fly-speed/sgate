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
}

func (b *burstRecovery) loss(now time.Time, size protocol.ByteCount) {
	if size == 0 { // ECN signal: yield to congestion control.
		*b = burstRecovery{}
		return
	}
	if b.firstLoss.IsZero() {
		b.firstLoss = now
	}
	b.lastLoss = now
	b.lost += size
	b.start = time.Time{}
	b.delivered = 0
}

// Called only by CUBIC. After a short burst, wait three quiet RTTs before
// allowing bounded ACK-clocked growth. Persistent congestion, stale samples,
// a migration or a timeout must not resurrect an old window.
func (b *burstRecovery) ack(now time.Time, n, mtu protocol.ByteCount, base, srtt time.Duration) protocol.ByteCount {
	if base < 20*time.Millisecond || srtt <= 0 {
		return 0
	}
	if !b.lastLoss.IsZero() {
		gap := now.Sub(b.lastLoss)
		if gap < 3*srtt {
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
			return b.bdp
		} else {
			*b = burstRecovery{}
		}
	}
	elapsed := now.Sub(b.start)
	if b.start.IsZero() || elapsed > time.Second {
		b.start = now
		b.delivered = 0
		return 0
	}
	b.delivered += n
	if elapsed >= max(250*time.Millisecond, 4*base) {
		if srtt <= base+base/3 {
			b.bdp = min(48*mtu, protocol.ByteCount(int64(b.delivered)*int64(base)/int64(elapsed)))
			b.sample = now
		}
		b.start = now
		b.delivered = 0
	}
	return 0
}
