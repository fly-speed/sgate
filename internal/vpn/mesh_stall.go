package vpn

import "time"

// Sample only on the existing control heartbeat. The normal cost owner
// continues to update its estimate. Either direction can report an outage,
// but a peer's alarm is never reflected back as our own.
type meshStall struct {
	last                                time.Time
	ack, pto, timedOut, frames, retries uint64
	burst                               bool
	previous                            uint64
	clean                               time.Time
	tcpReply                            time.Time
}

func (q *meshQuality) edgeCost() int {
	if q.outgoing.Degraded || q.peer.Degraded {
		return meshMaxCost
	}
	return meshEdgeCost(q.outgoing.Cost)
}

func (q *meshQuality) setDegraded(b bool) {
	v := &q.outgoing
	v.Degraded = b
	v.Cost = meshEdgeCost(v.Cost)
	v.Score = meshEdgeCost(v.Score)
	v.Seq++
	q.stall.clean = time.Time{}
}

func (q *meshQuality) sampleStall(now time.Time, m *meshQUICMetrics) bool {
	s := &q.stall
	var ack, pto, timedOut, frames, retries uint64
	var consecutive uint32
	if m != nil {
		timedOut, frames, retries = m.timeLoss.Load(), m.smallFrames.Load(), m.gapRetries.Load()
		ack, pto, consecutive = m.acked.Load(), m.pto.Load(), m.consecutivePTO.Load()
	}
	elapsed := now.Sub(s.last)
	delta := pto - s.pto
	confirmed := ack - s.ack
	progress := ack > s.ack
	// A lossy path can keep acknowledging packets and never back off
	// enough to trip PTO. Use resolved packets so delayed ACKs and
	// in-flight data don't count as losses. Ignore reorder-only reports.
	losses := timedOut - s.timedOut
	// Repeated repairs requested by the peer corroborate loss in this
	// direction. Only then count 10–20% time losses towards the same
	// two-heartbeat alarm. A single gap, PTO or reorder is insufficient.
	repairPressure := retries >= s.retries && retries-s.retries >= 3 && losses >= (confirmed+8)/9
	burst := m != nil && timedOut >= s.timedOut && ack >= s.ack &&
		losses >= 8 && (losses >= (confirmed+3)/4 || repairPressure) && frames > s.frames
	s.last, s.ack, s.pto, s.timedOut, s.frames, s.retries = now, ack, pto, timedOut, frames, retries
	if elapsed < 500*time.Millisecond || elapsed > 2500*time.Millisecond {
		s.previous = 0
		s.burst = false
		s.clean = time.Time{}
		return false
	}
	// Several backed-off probes with no progress, or sustained repeated
	// timeouts despite occasional ACKs. A single burst cannot trigger both bins.
	// Fast links can trip the PTO timer repeatedly during a scheduler
	// pause despite healthy delivery. Don't count that interval towards
	// sustained trouble without time losses or stalled ACK progress.
	suspect := delta
	if losses == 0 && confirmed > 4*delta {
		suspect = 0
	}
	severe := burst && s.burst || consecutive >= 4 && !progress || suspect >= 2 && s.previous >= 2 && suspect+s.previous >= 6
	s.previous, s.burst = suspect, burst
	if !q.outgoing.Degraded {
		if !severe {
			return false
		}
		q.setDegraded(true)
		return true
	}
	// TCP can remain established while one direction is blackholed.
	// Require a recent round trip from the regular 5s quality probes.
	if m == nil {
		progress = !s.tcpReply.IsZero() && now.Sub(s.tcpReply) <= 6*time.Second
	}
	if burst || delta != 0 || consecutive != 0 || !progress {
		s.clean = time.Time{}
		return false
	}
	if s.clean.IsZero() {
		s.clean = now
	}
	if now.Sub(s.clean) < 15*time.Second {
		return false
	}
	q.setDegraded(false)
	return true
}

func (m *meshNetwork) checkStall(l *overlayLink, now time.Time) {
	m.mu.Lock()
	changed := m.links[l.meshNext] == l && l.quality.sampleStall(now, l.meshQUIC)
	m.mu.Unlock()
	if changed {
		m.publishTopology()
	}
}

// Carry an alarm across a short reconnect, including a TCP fallback.
// Membership is checked by the caller before installing or removing the link.
// Never let a late close of the old generation contaminate its replacement.
func (m *meshNetwork) rememberStallLocked(id string, l *overlayLink, now time.Time) {
	if m.links[id] != l {
		return
	}
	end := l.endReason.Load()
	timeout := end != nil && end.Class == "timeout" && (end.Stage == "control_read" || end.Stage == "control_write")
	if timeout || l.quality.outgoing.Degraded || l.quality.peer.Degraded {
		if m.unstable == nil {
			m.unstable = make(map[string]time.Time)
		}
		m.unstable[id] = now.Add(time.Minute)
	} else {
		delete(m.unstable, id)
	}
}

func (m *meshNetwork) restoreStallLocked(id string, l *overlayLink) {
	if l.multiHop && l.heartbeat == time.Second && l.started.Before(m.unstable[id]) {
		l.quality.setDegraded(true)
	}
	delete(m.unstable, id)
}
