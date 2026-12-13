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
	first     Bandwidth
	peak      Bandwidth
	peakAt    time.Time
	skipDip   bool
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
	// Use only recent sustained delivery as a recovery reference.
	// Never let one compressed sample set the reference.
	if w.rate > 0 && (now.Sub(w.peakAt) > 4*time.Second || min(sample, w.rate) >= w.peak) {
		w.peak, w.peakAt = min(sample, w.rate), now
	}
	// Do not feed a short loss-induced window cut straight back into
	// the rate ceiling. CUBIC still bounds the actual send rate. Consume
	// this allowance once, including when the interval stayed healthy.
	skipDip := w.skipDip
	w.skipDip = false
	// Keep small-window relay paths on their existing pacing policy.
	// Loss recovery and application stalls can briefly deliver far less
	// than the path supports. Release the ceiling immediately and wait for
	// two full-rate samples before rearming it. Keep the smaller relay links
	// on normal CUBIC and do not suppress growth after a window collapse.
	if sample < 800*1024*BytesPerSecond {
		w.first = 0
		w.rate = 0
	} else if w.first == 0 {
		w.first = sample
	} else if w.rate == 0 {
		// ACK compression in the second interval should not dictate
		// the entire initial rate. Leave room for startup growth.
		w.rate = min(sample, w.first*5/4)
	} else if sample > w.rate && w.peak > w.rate+w.rate/20 && now.Sub(w.peakAt) <= 4*time.Second {
		// A deep cutback can leave the pacing ceiling far below a
		// recently sustained rate. Follow actual increases faster up to
		// that rate. A compressed ACK train can add at most 5% per sample.
		w.rate += min(sample-w.rate, w.peak-w.rate, w.rate/10) / 2
	} else if skipDip && sample < w.rate && sample >= w.rate*3/4 {
		return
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
