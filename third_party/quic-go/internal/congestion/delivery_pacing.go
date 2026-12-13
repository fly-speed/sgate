package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// deliveryPacing smooths CUBIC bursts on small-BDP paths with repeated loss.
// Only constrain pacing, never raise the window or bypass loss recovery.
type deliveryPacing struct {
	start       time.Time
	acked, lost protocol.ByteCount
	limit       Bandwidth
	clean       int
}

func (d *deliveryPacing) ack(now time.Time, bytes, mtu protocol.ByteCount, minRTT time.Duration) {
	if minRTT <= 0 || minRTT >= 20*time.Millisecond {
		*d = deliveryPacing{}
		return
	}
	elapsed := now.Sub(d.start)
	if d.start.IsZero() || elapsed > time.Second {
		*d = deliveryPacing{start: now}
		return
	}
	d.acked += bytes
	if elapsed < 500*time.Millisecond {
		return
	}
	rate := BandwidthFromDelta(d.acked, elapsed)
	if d.acked >= 40*mtu && d.lost >= 3*mtu && d.lost*20 >= d.acked {
		d.limit = rate
		d.clean = 0
	} else if d.limit != 0 {
		// Probe for more capacity, accelerating after clean intervals so a
		// temporary bottleneck or an application-limited sample can't pin us.
		if d.lost == 0 {
			d.clean++
		} else {
			d.clean = 0
		}
		if d.clean >= 10 || d.acked < 20*mtu {
			d.limit = 0
		} else if d.lost*50 > d.acked {
			d.limit = d.limit * 98 / 100
		} else {
			d.limit += d.limit / Bandwidth(max(8, 50-5*d.clean))
		}
	}
	d.start = now
	d.acked, d.lost = 0, 0
}
