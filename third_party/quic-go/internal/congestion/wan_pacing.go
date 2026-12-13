package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// wanPacing limits ACK-compression bursts on sustained high-rate transfers.
// It only lowers the pacer rate; CUBIC still owns the window and recovery.
type wanPacing struct {
	start     time.Time
	acked     protocol.ByteCount
	rate      Bandwidth
	clean     int
	rampStart time.Time
	rampBytes protocol.ByteCount
	ramp      Bandwidth
}

func (w *wanPacing) ack(now time.Time, n protocol.ByteCount, base time.Duration) {
	if base < 20*time.Millisecond {
		*w = wanPacing{}
		return
	}
	dt := now.Sub(w.start)
	if w.start.IsZero() || dt > time.Second {
		*w = wanPacing{start: now}
		return
	}
	w.acked += n
	if dt < max(400*time.Millisecond, 3*base) {
		return
	}
	sample := BandwidthFromDelta(w.acked, dt)
	w.start, w.acked = now, 0
	// Keep small-window relay paths on their existing pacing policy.
	// Loss recovery and application stalls can briefly deliver far less
	// than the path supports. Release the ceiling immediately and wait for
	// two full-rate samples before rearming it. Keep the smaller relay links
	// on normal CUBIC and do not suppress growth after a window collapse.
	if sample < 800*1024*BytesPerSecond {
		w.clean = 0
		w.rate = 0
	} else if w.clean == 0 {
		w.clean = 1
	} else if w.rate == 0 {
		w.rate = sample
	} else {
		// Bound the influence of a single compressed ACK train. A sustained
		// improvement still raises the ceiling on each sampling interval.
		w.rate = (3*w.rate + min(sample, w.rate*3/2)) / 4
	}
}

// Bound the initial exponential burst while the sustained-rate filter
// is still cold. Short or sparse samples do not impose a rate limit.
func (w *wanPacing) startup(now time.Time, n protocol.ByteCount, base time.Duration) {
	if base < 20*time.Millisecond {
		return
	}
	dt := now.Sub(w.rampStart)
	if w.rampStart.IsZero() || dt > time.Second {
		w.rampStart, w.rampBytes, w.ramp = now, 0, 0
		return
	}
	w.rampBytes += n
	if dt < 2*base {
		return
	}
	w.ramp = BandwidthFromDelta(w.rampBytes, dt)
	if w.ramp < 512*1024*BytesPerSecond {
		w.ramp = 0
	}
	w.rampBytes, w.rampStart = 0, now
}
