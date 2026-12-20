package vpn

import "time"

// Read only from the dialer's preference watcher, outside the routing lock.
// TCP counts acknowledged bytes and retransmitted segments. QUIC measures
// payload written and packet loss, not retransmissions of individual frames.
type meshSample struct {
	at                time.Time
	bytes, sent, lost uint64
	rtt               time.Duration
}

func (l *overlayLink) transportSample(now time.Time) meshSample {
	if q := l.meshQUIC; q != nil {
		return meshSample{now, l.trafficTX.Load(), q.sent.Load(), q.lost.Load(), time.Duration(q.rtt.Load()) * time.Microsecond}
	}
	if l.wire == "tcp" {
		return meshTCPSample(l.conn, now)
	}
	return meshSample{}
}

func adaptivePair(a, b string) bool {
	return a == "tcp" && b == "quic" || a == "quic" && b == "tcp"
}

type meshTrend struct {
	prev    meshSample
	peak    uint64
	floor   time.Duration
	bad     int
	history [6]meshSample
	until   time.Time
	healthy int
}

// Require sustained impairment under load. A quiet stream, one burst of
// loss, or an application finishing a transfer must not trigger migration.
func (t *meshTrend) update(s meshSample) bool {
	p := t.prev
	t.prev = s
	dt := s.at.Sub(p.at)
	if p.at.IsZero() || dt <= 0 || dt > 12*time.Second || s.sent < p.sent || s.lost < p.lost || s.bytes < p.bytes {
		*t = meshTrend{prev: s, floor: s.rtt}
		return false
	}
	if s.rtt > 0 && (t.floor == 0 || s.rtt < t.floor) {
		t.floor = s.rtt
	}
	rate := uint64(float64(s.bytes-p.bytes) / dt.Seconds())
	t.peak = max(rate, t.peak*97/100)
	sent, lost := s.sent-p.sent, s.lost-p.lost
	slow := t.peak >= 256<<10 && rate < t.peak/2
	delayed := t.floor > 0 && s.rtt > t.floor*2+50*time.Millisecond
	loss := sent >= 64 && lost*100 >= sent*4
	severe := sent >= 64 && lost*100 >= sent*8
	stalled := slow && lost >= 3 && rate < 32<<10
	if stalled || severe && rate < 512<<10 || loss && (slow || delayed) || slow && delayed && sent >= 64 {
		t.bad = min(5, t.bad+1)
	} else {
		t.bad = max(0, t.bad-2)
	}
	// A lossy long-haul TCP flow can fall below 64 segments per tick.
	// Aggregate six deltas, requiring loss in separate intervals. Keep
	// probing across sparse feedback or temporary diversion via a relay.
	copy(t.history[:], t.history[1:])
	t.history[len(t.history)-1] = meshSample{at: p.at, sent: sent, lost: lost, bytes: s.bytes - p.bytes}
	var packets, drops, bytes uint64
	bins := 0
	for _, d := range t.history {
		packets += d.sent
		drops += d.lost
		bytes += d.bytes
		if d.lost > 0 {
			bins++
		}
	}
	span := s.at.Sub(t.history[0].at)
	persistent := !t.history[0].at.IsZero() && bins >= 3 && packets >= 48 && drops >= 5 && drops*100 >= packets*5 && bytes >= 32<<10 && float64(bytes)/span.Seconds() < 512<<10
	if rate >= 512<<10 && lost*100 < sent*2 && !delayed {
		t.healthy++
	} else {
		t.healthy = 0
	}
	// A long-haul flow can recover while the alternative authenticates.
	// Discard stale loss bins after a full clean high-rate sample.
	if meshBulkRecovered(p, s) {
		t.bad = 0
		t.history = [6]meshSample{}
		persistent = false
		t.until = time.Time{}
	}
	if t.healthy >= 2 {
		t.until = time.Time{}
	}
	if persistent {
		t.until = s.at.Add(30 * time.Second)
	}
	return t.bad >= 3 || s.at.Before(t.until)
}

func adaptiveEndpoint(n MeshMember, l *overlayLink, degraded bool) string {
	if !l.adaptive || !l.preference || l.dialEndpoint == "" || !degraded {
		return preferredMeshEndpoint(n, l)
	}
	for _, ep := range n.endpoints() {
		if w, _, err := meshEndpoint(ep); err == nil && adaptivePair(w, l.wire) {
			return ep
		}
	}
	return preferredMeshEndpoint(n, l)
}

func meshBulkRecovered(a, b meshSample) bool {
	dt := b.at.Sub(a.at)
	return dt >= 500*time.Millisecond && dt <= 12*time.Second && b.sent >= a.sent+256 && b.lost == a.lost && b.bytes >= a.bytes && float64(b.bytes-a.bytes) >= 3*(1<<20)*dt.Seconds() && b.rtt > 0 && b.rtt <= a.rtt+50*time.Millisecond
}

// Sustained loss on a lightly loaded WAN is a poor time to move reliable
// control traffic onto datagrams. Wait for fresh measurements after recovery.
func (t *meshTrend) lossyControlPath() bool {
	if t.prev.rtt < 100*time.Millisecond || t.history[0].at.IsZero() {
		return false
	}
	var sent, lost, bytes uint64
	bins := 0
	for _, h := range t.history {
		sent += h.sent
		lost += h.lost
		bytes += h.bytes
		if h.lost > 0 {
			bins++
		}
	}
	return bins >= 3 && sent >= 40 && lost >= 5 && lost*100 >= sent*5 && bytes < 256<<10
}

// A successful QUIC handshake alone does not demonstrate delivery under
// load. Defer discretionary return on a lossy WAN, and let a progressing
// TCP download finish before migrating. A sustained stall can still fail over.
func (t *meshTrend) deferQUIC(degraded bool) bool {
	if t.prev.rtt < 100*time.Millisecond || t.history[0].at.IsZero() {
		return false
	}
	var sent, lost, bytes uint64
	for _, s := range t.history {
		sent += s.sent
		lost += s.lost
		bytes += s.bytes
	}
	span := t.prev.at.Sub(t.history[0].at)
	if span <= 0 {
		return false
	}
	rate := float64(bytes) / span.Seconds()
	if degraded {
		return rate >= 256<<10 && t.prev.rtt < 500*time.Millisecond
	}
	return rate >= 64<<10 || lost >= 2 && lost*100 >= sent*2
}
