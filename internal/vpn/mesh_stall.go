package vpn

import "time"

// Sample only on the existing control heartbeat. The normal cost owner
// continues to update its estimate. Either direction can report an outage,
// but a peer's alarm is never reflected back as our own.
type meshStall struct {
	overflows                           uint64
	sharedPending                       bool
	sharedUntil                         time.Time
	repair                              meshRepairPressure
	last                                time.Time
	ack, pto, timedOut, frames, retries uint64
	burst                               bool
	previous                            uint64
	mildBins                            uint8
	clean                               time.Time
	tcpReply                            time.Time
}

// Count only pressure corroborated by peer feedback and time loss.
// Sampling the existing heartbeat adds no per-packet timer or goroutine.
type meshRepairPressure struct {
	blocked, requests, expired, full uint64
	busy, failed                     uint8
}

func (p *meshRepairPressure) observe(m *meshQUICMetrics, valid, active, lost bool) bool {
	if m == nil {
		*p = meshRepairPressure{}
		return false
	}
	b, r, e, f := m.gapBlocked.Load(), m.gapReceived.Load(), m.gapUncovered.Load(), m.gapFull.Load()
	prev := *p
	p.blocked, p.requests, p.expired, p.full = b, r, e, f
	if !valid || b < prev.blocked || r < prev.requests || e < prev.expired || f < prev.full {
		p.busy, p.failed = 0, 0
		return false
	}
	p.busy = (prev.busy << 1) & 7
	p.failed = (prev.failed << 1) & 7
	if !active || !lost || b-prev.blocked < 8 || r == prev.requests {
		return false
	}
	p.busy |= 1
	if e > prev.expired || f > prev.full {
		p.failed |= 1
	}
	// At least two of the last three samples, including this one.
	return p.busy&6 != 0 && p.failed != 0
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
	return q.sampleLinkStall(now, m, nil, nil)
}

func (q *meshQuality) sampleLinkStall(now time.Time, m *meshQUICMetrics, net *meshNetwork, link *overlayLink) bool {
	s := &q.stall
	// ACK progress only covers admitted packets. An overloaded sender
	// can still ACK on every heartbeat while dropping new packets. Sample
	// overflow by session, including queues drained between heartbeats.
	// This can delay recovery, never trigger a new alarm on its own.
	pressure := false
	if link != nil && m != nil {
		full := link.queueOverflows.Load()
		pressure = full != s.overflows || len(link.queue) >= meshBacklogThreshold
		s.overflows = full
	}
	pending := s.sharedPending
	s.sharedPending = false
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
	frequent := retries >= s.retries && retries-s.retries >= 3
	repairPressure := frequent && losses >= (confirmed+8)/9
	burst := m != nil && timedOut >= s.timedOut && ack >= s.ack &&
		losses >= 8 && (losses >= (confirmed+3)/4 || repairPressure) && frames > s.frames
	valid := elapsed >= 500*time.Millisecond && elapsed <= 2500*time.Millisecond && !s.last.IsZero() && timedOut >= s.timedOut && ack >= s.ack && frames >= s.frames && pto >= s.pto && retries >= s.retries
	prior := s.repair
	congested := s.repair.observe(m, valid, frames > s.frames, losses > 0)
	// A saturated writer can lose a full additional second waiting for
	// another heartbeat. Require actual time losses, sustained contention
	// and multiple distinct failures within this same valid sample.
	if valid && losses >= 8 && s.repair.busy&1 != 0 &&
		s.repair.blocked-prior.blocked >= 16 && s.repair.requests-prior.requests >= 8 &&
		s.repair.full-prior.full >= 4 {
		congested = true
	}
	s.last, s.ack, s.pto, s.timedOut, s.frames, s.retries = now, ack, pto, timedOut, frames, retries
	if !valid {
		s.previous = 0
		s.mildBins = 0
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
	// With steady ACK progress and less than 5% time loss, require
	// one additional heartbeat to corroborate a PTO-only alarm.
	// Never defer a blackhole or two consecutive burst windows.
	mild := suspect >= 2 && confirmed > 4*delta && consecutive == 0 &&
		losses > 0 && losses <= (confirmed-1)/19 && !frequent
	if mild {
		s.mildBins = min(3, s.mildBins+1)
	} else {
		s.mildBins = 0
	}
	timeoutAlarm := suspect >= 2 && s.previous >= 2 && suspect+s.previous >= 6
	stalled := consecutive >= 4 && !progress
	sustained := burst && s.burst
	if timeoutAlarm && s.mildBins == 2 && !stalled && !sustained {
		m.alarmDeferred.Add(1)
		timeoutAlarm = false
	}
	// An isolated cluster crossing a heartbeat boundary may affect the
	// next hop of the proposed detour too. Confirm once, without publishing
	// asymmetric local route overrides. A still-impaired next sample wins.
	// Late gap reports can outlive a shared burst. With healthy ACK
	// progress, require fresh pressure rather than counting those reports
	// twice. Still fail closed on stalled delivery or active PTO.
	if pending && m != nil && (!progress || consecutive != 0 || suspect >= 2 && !mild ||
		frequent && losses >= 3 && repairPressure) {
		timeoutAlarm = true
	}
	severe := sustained || stalled || timeoutAlarm || congested
	s.previous, s.burst = suspect, burst
	if !q.outgoing.Degraded {
		// The first burst sample precedes a sustained-loss switch by a
		// heartbeat. Let a quiet writer advertise its tail while the old
		// reverse route is still selected. No new timer or route change.
		if burst && !sustained && progress && !pressure && link != nil &&
			link.multiHop && link.routing && len(link.queue) == 0 {
			link.prepareSwitch(now)
		}
		if !severe {
			return false
		}
		if net != nil && !pending && !now.Before(s.sharedUntil) && !congested && !stalled && consecutive == 0 &&
			confirmed >= 8 && losses > 0 && losses < confirmed && net.sharedBurstLocked(link, now) {
			s.sharedPending = true
			s.sharedUntil = now.Add(15 * time.Second)
			m.alarmShared.Add(1)
			m.alarmDeferred.Add(1)
			return false
		}
		switch {
		case stalled:
			m.alarmStall.Add(1)
		case congested:
			m.alarmRepair.Add(1)
		case sustained:
			m.alarmBurst.Add(1)
		default:
			m.alarmTimeout.Add(1)
		}
		q.setDegraded(true)
		return true
	}
	// TCP can remain established while one direction is blackholed.
	// Require a recent round trip from the regular 5s quality probes.
	if m == nil {
		progress = !s.tcpReply.IsZero() && now.Sub(s.tcpReply) <= 6*time.Second
	}
	if pressure || congested || burst || delta != 0 || consecutive != 0 || !progress {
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
	changed := m.links[l.meshNext] == l && l.quality.sampleLinkStall(now, l.meshQUIC, m, l)
	if changed && !l.quality.outgoing.Degraded {
		l.backlogAlarm.Store(false)
	}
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

// Reserve most of the queue for packets generated while the control
// stream catches up. Never publish routes from a QUIC callback.
const meshBacklogThreshold = meshTCPDatagramQueueSize / 8

func (l *overlayLink) noteMeshBacklog() {
	if !l.multiHop || l.meshQUIC == nil || l.meshServer == nil || l.backlogAlarm.Load() {
		return
	}
	// Reordered packets alone cannot wake the watcher. A short
	// backlog that drains before inspection needs new loss evidence.
	lost := l.meshQUIC.timeLoss.Load()
	if lost <= l.backlogLoss.Load() {
		return
	}
	m := l.meshServer.mesh
	if m == nil || m.routeWake == nil || !meshRecentBurst(l.meshQUIC, time.Now()) || !l.backlogAlarm.CompareAndSwap(false, true) {
		return
	}
	l.backlogLoss.Store(lost)
	m.backlogPending.Store(true)
	m.signalRouteWatcher()
}

// Called by the topology watcher under m.mu. Only an installed session
// can change its own metric. Leave recovery to the normal clean interval.
func (m *meshNetwork) markBacklogsLocked(now time.Time) bool {
	if !m.backlogPending.Swap(false) {
		return false
	}
	changed := false
	for _, l := range m.links {
		if !l.backlogAlarm.Load() || l.quality.outgoing.Degraded {
			continue
		}
		if len(l.queue) < meshBacklogThreshold || l.conn.Context().Err() != nil ||
			!meshRecentBurst(l.meshQUIC, now) || l.meshQUIC.timeLoss.Load() <= l.quality.stall.timedOut {
			l.backlogAlarm.Store(false)
			continue
		}
		l.quality.setDegraded(true)
		m.s.cfg.Stats.meshBacklogAlarm.Add(1)
		changed = true
	}
	return changed
}

// Only called under the mesh lock on a new loss alarm. Require two
// distinct time-threshold losses on each live alternative, never merely
// a reordered packet. Unknown or healthy alternatives veto deferral.
func (m *meshNetwork) sharedBurstLocked(l *overlayLink, now time.Time) bool {
	if l == nil || !l.multiHop || !l.routing || l.meshQUIC == nil || l.backlogAlarm.Load() || len(l.queue) >= meshBacklogThreshold || l.quality.peer.Degraded || l.ctx == nil || l.ctx.Err() != nil {
		return false
	}
	at := l.meshQUIC.timeLossAt.Load()
	const span = int64(400 * time.Millisecond)
	age := now.UnixNano() - at
	if at == 0 || age < 0 || age > int64(time.Second) {
		return false
	}
	relay := false
	for id, x := range m.links {
		if x == l {
			continue
		}
		if x.ctx == nil || x.ctx.Err() != nil || !x.routing || !x.multiHop || x.meshQUIC == nil {
			return false
		}
		last, prev := x.meshQUIC.timeLossAt.Load(), x.meshQUIC.priorTimeLossAt.Load()
		if prev == 0 || last < prev || last-prev > span || last > now.UnixNano() || last-at > span || at-last > span {
			return false
		}
		if n, ok := m.s.cfg.Mesh.member(id); ok && n.Relay {
			relay = true
		}
	}
	return relay
}
