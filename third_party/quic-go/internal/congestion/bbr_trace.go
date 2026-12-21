package congestion

import (
	"log"
	"os"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Optional bounded diagnostics. No addresses, packet bodies or wire IDs.
var bbrTraceDuration string
var traceUntil = func() time.Time {
	s, ok := os.LookupEnv("SGATE_QUIC_BBR_TRACE")
	if !ok {
		s = bbrTraceDuration
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return time.Time{}
	}
	return time.Now().Add(min(d, time.Hour))
}()
var traceSequence atomic.Uint64

type bbrTrace struct {
	lastACK      time.Time
	gaps, over20 int
	maxGap       time.Duration
	id           uint64
	next         time.Time
	lost         int64
	start        time.Time
	base         int64
	sustained    float64
}

func (b *BBRSender) sample(now time.Time, in protocol.ByteCount, event string) {
	t := b.trace
	if !now.Before(traceUntil) {
		b.trace = nil
		return
	}
	// One callback per newly acknowledged packet, so collapse equal
	// receive timestamps before counting ACK arrival gaps.
	if event == "ack" && now.After(t.lastACK) {
		if !t.lastACK.IsZero() {
			gap := now.Sub(t.lastACK)
			t.gaps++
			if gap >= 20*time.Millisecond {
				t.over20++
			}
			t.maxGap = max(t.maxGap, gap)
		}
		t.lastACK = now
	}
	if event == "ack" && now.Before(t.next) {
		return
	}
	// Observe a longer delivery window without feeding it into pacing.
	if event == "attempt" || t.start.IsZero() {
		t.start, t.base, t.sustained = now, b.delivered, 0
	} else if span := now.Sub(t.start); b.minRTT > 0 && span >= 4*b.minRTT {
		t.sustained = 0
		if span < 8*b.minRTT && b.delivered-t.base >= int64(64*b.mtu) {
			t.sustained = float64(b.delivered-t.base) / span.Seconds()
		}
		t.start, t.base = now, b.delivered
	}
	t.next = now.Add(500 * time.Millisecond)
	if b.lastBulk.IsZero() || now.Sub(b.lastBulk) > time.Second {
		t.next = now.Add(5 * time.Second)
	}
	log.Printf("bbr_sample ts=%d id=%d ev=%s mode=%s phase=%d flat=%d bw=%d pace=%d cwnd=%d flight=%d min_us=%d rtt_us=%d loss=%.4f recovery=%t cut=%t acked=%d lost=%d idle_ms=%d cache=%d cache_ms=%d batch=%d sustained=%d gaps=%d over20=%d max_gap_us=%d",
		now.UnixMilli(), t.id, event, [...]string{"startup", "drain", "bw", "rtt"}[b.mode], b.phase, b.flat, int64(b.bw), int64(b.pacing), b.cwnd, in, b.minRTT.Microseconds(), b.rtt.SmoothedRTT().Microseconds(), b.loss, b.recovery, b.constrained, b.delivered, t.lost, ageMS(now, b.lastBulk), int64(b.deliveryRate), ageMS(now, b.lastDelivery), b.budgetTarget()/b.mtu, int64(t.sustained), t.gaps, t.over20, t.maxGap.Microseconds())
	t.gaps, t.over20, t.maxGap = 0, 0, 0
}
func ageMS(now, t time.Time) int64 {
	if t.IsZero() {
		return -1
	}
	return now.Sub(t).Milliseconds()
}
