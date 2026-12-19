package vpn

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// A relay can learn the preferred path before the final host. Quarantine
// host datagrams during convergence. Never forward or inject on an alternate
// path until it actually wins the normal reverse route check.
// Cost changes propagate over a separate control stream. Allow a delayed
// update to catch up without adding latency to traffic on the selected path.
// The previous path also has to drain batches already queued at the relay.
const (
	meshOfferTTL       = 60 * time.Millisecond
	meshTransitPublish = 12 * time.Millisecond
	meshHandoverTTL    = 640 * time.Millisecond
	meshDrainTTL       = 320 * time.Millisecond
	// Allow a 320 packet/s flow to drain for the normal transition
	// interval plus a final batch. Both caps remain hard limits.
	meshHandoverLimit = 224
	// The slot cap also applies when inbound loss extends the TTL beyond 960 ms.
	// Bound the extra 96 payloads to 24 KiB across all routes.
	meshExtendedLimit = 320
	meshDrainLimit    = 128
)

type meshPendingIP struct {
	// A direct-neighbor hint permits waiting for the next control update
	// only. It never qualifies as proof of the reverse route.
	awaitOffer  time.Time
	link        *overlayLink
	origin, via string
	target      string
	out         *overlayLink
	releaseAt   time.Time
	until       time.Time
	extension   time.Duration
	data        []byte
}

func (m *meshNetwork) signalRouteWatcher() {
	select {
	case m.routeWake <- struct{}{}:
	default:
	}
}

// An advertisement permits bounded quarantine only. Delivery always
// requires an active reverse route on the same authenticated session.
func (m *meshNetwork) advertisedLocked(l *overlayLink, via, origin string, now time.Time) bool {
	if l == nil || m.links[via] != l || !l.multiHop || !l.routing || l.conn.Context().Err() != nil || now.Sub(l.routesAt) > meshTopologyTTL {
		return false
	}
	for _, path := range l.routePaths {
		if len(path) >= 2 && path[0] == via && path[len(path)-1] == origin {
			return true
		}
	}
	return false
}

// Keep the normal quarantine on healthy paths. A late control update can
// trail the data on either the previous or the candidate next hop. Allow
// at most one extra drain interval, fixed at admission. A stale RTT sample
// without recent loss is insufficient unless it exceeds twice the baseline.
func (m *meshNetwork) slowHandoverLocked(l *overlayLink, origin string, now time.Time) bool {
	r, ok := m.route(origin)
	if !ok || r.link == l {
		return false
	}
	for _, hop := range []*overlayLink{l, r.link} {
		q := hop.meshQUIC
		if q == nil {
			continue
		}
		loss := q.lastLoss.Load()
		age := now.UnixNano() - loss
		if loss > 0 && age >= 0 && age < int64(meshHandoverTTL) {
			prev := q.previousLoss.Load()
			if prev > 0 && loss >= prev && loss-prev <= int64(100*time.Millisecond) {
				return true
			}
		}
		baseline, latest := q.rtt.Load(), q.latestRTT.Load()
		if baseline > 0 && latest >= 150000 && latest/2 >= baseline {
			return true
		}
	}
	return false
}

func (m *meshNetwork) holdIP(l *overlayLink, via, origin string, p []byte) bool {
	return m.holdForRoute(l, via, origin, "", p)
}

// A local packet may arrive before a two-hop offer. Quarantine it until
// that exact session advertises the source and wins the reverse route.
// During a three-hop detour the penultimate relay may still reach the
// source through the destination. A fresh two-hop offer allows waiting,
// never forwarding. Bind both authenticated sessions and reserve at
// least half the ordinary handover capacity for local delivery.
func (m *meshNetwork) holdForRoute(l *overlayLink, via, origin, target string, p []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var awaitOffer time.Time
	if !m.advertisedLocked(l, via, origin, now) {
		back, ok := m.route(origin)
		peer, known := m.s.cfg.Mesh.member(via)
		if !ok || back.hops != 2 || back.link == l || !known || !peer.Relay ||
			len(m.pendingIP) >= 12 || l == nil || m.links[via] != l || !l.multiHop || !l.routing ||
			l.conn.Context().Err() != nil || l.routesAt.IsZero() || now.Before(l.routesAt) ||
			now.Sub(l.routesAt) >= meshTopologyTTL || !slices.Contains(l.topologyIDs, origin) {
			return false
		}
		awaitOffer = l.routesAt
	}
	var out *overlayLink
	if target != "" {
		back, ok := m.route(origin)
		fwd, live := m.route(target)
		if !ok || !live || len(m.pendingIP) >= meshHandoverLimit/2 ||
			fwd.hops != 1 || fwd.next != target || fwd.link != m.links[target] || !fwd.link.routing ||
			!fwd.link.multiHop || fwd.link == l || back.hops != 2 ||
			(back.link != fwd.link && back.link != l) || awaitOffer.IsZero() && !slices.ContainsFunc(l.routePaths, func(path []string) bool { return len(path) == 2 && path[0] == via && path[1] == origin }) {
			return false
		}
		out = fwd.link
	}
	if len(m.pendingIP) >= meshHandoverLimit {
		// A normal entry may expire ahead of a slow one. Compact in
		// arrival order without evicting a still-authorized candidate.
		// Admissions and drains maintain the minimum across both TTLs.
		if !now.Before(m.pendingReap) {
			before := len(m.pendingIP)
			m.pendingReap = time.Time{}
			m.pendingIP = slices.DeleteFunc(m.pendingIP, func(v meshPendingIP) bool {
				if !now.Before(v.until) {
					return true
				}
				if m.pendingReap.IsZero() || v.until.Before(m.pendingReap) {
					m.pendingReap = v.until
				}
				return false
			})
			if expired := before - len(m.pendingIP); expired != 0 {
				m.s.cfg.Stats.meshExpired.Add(uint64(expired))
				m.s.cfg.Stats.meshRejected.Add(uint64(expired))
				m.s.cfg.Stats.drops.Add(uint64(expired))
			}
		}
		if len(m.pendingIP) >= meshHandoverLimit {
			head := m.pendingIP[0]
			// A loss signal can age out before the path converges. Only
			// reserve space for the same authenticated small-packet flow.
			// This never extends an individual packet's expiry.
			if len(m.pendingIP) >= meshExtendedLimit || len(p) > 256 || head.extension == 0 || head.link != l || head.origin != origin || head.via != via {
				m.s.cfg.Stats.meshFull.Add(1)
				return false
			}
		}
	}
	m.s.cfg.Stats.meshHeld.Add(1)
	v := meshPendingIP{target: target, out: out, link: l, origin: origin, via: via, until: now.Add(meshHandoverTTL), data: bytes.Clone(p)}
	// Loss on the incoming direct leg may not register as a local
	// send loss. Only queued multi-record or paired single NACKs from
	// this exact live session qualifies. Never change route costs,
	// refresh an existing expiry or widen the receive authorization.
	r, ok := m.route(origin)
	if awaitOffer.IsZero() && out == nil && ok && r.hops == 1 && r.link != l && r.link == m.links[origin] && r.link.meshQUIC != nil && len(p) <= 256 {
		deadline := max(r.link.meshQUIC.burstDeadline.Load(), r.link.meshQUIC.pairedGapAt.Load())
		if deadline > 0 && now.Sub(meshEpoch) < time.Duration(deadline)+meshHandoverTTL {
			v.extension = 2 * meshDrainTTL
		}
	}
	if awaitOffer.IsZero() && out == nil && v.extension == 0 && m.slowHandoverLocked(l, origin, now) {
		v.extension = meshDrainTTL
	}
	if v.extension > 0 {
		v.until = v.until.Add(v.extension)
		m.s.cfg.Stats.meshExtended.Add(1)
	}
	if out != nil {
		v.until = now.Add(meshDrainTTL)
		m.s.cfg.Stats.meshTransitHeld.Add(1)
	}
	if !awaitOffer.IsZero() {
		v.awaitOffer = awaitOffer
		v.until = now.Add(meshOfferTTL)
	}
	n := len(m.pendingIP)
	m.pendingIP = append(m.pendingIP, v)
	if n == 0 || v.until.Before(m.pendingReap) {
		m.pendingReap = v.until
		m.signalRouteWatcher()
	} else if ok && r.link == l && r.next == via {
		// The watcher may have drained the route publication between the
		// reverse-path check and acquiring m.mu. A prior pending packet
		// can keep the deadline unchanged. Recheck now, without extending
		// any expiry or bypassing the normal authorization on release.
		m.signalRouteWatcher()
	}
	return true
}

// One timer on the topology watcher only while there are pending packets.
// Rebuilds trigger immediate rechecks. Never write to TUN under the mesh lock.
func (m *meshNetwork) drainHandover(now time.Time) time.Time {
	return m.drainHandoverAt(now, time.Now)
}

// Recheck at actual delivery time, including after a slow device write.
// Tests can advance the same clock used to construct the pending deadlines.
func (m *meshNetwork) drainHandoverAt(now time.Time, deliveryTime func() time.Time) time.Time {
	m.mu.Lock()
	var next time.Time
	var ready []meshPendingIP
	keep := m.pendingIP[:0]
	// Routes and advertisements are published under m.mu. A burst often
	// has hundreds of entries for the same path. Resolve once per run;
	// the unlocked receive still validates each session before delivery.
	var release time.Time
	var prev *meshPendingIP
	var advertised, selected bool
	for i, v := range m.pendingIP {
		if prev == nil || prev.link != v.link || prev.via != v.via || prev.origin != v.origin {
			r, ok := m.route(v.origin)
			selected = ok && r.link == v.link && r.next == v.via
			advertised = m.advertisedLocked(v.link, v.via, v.origin, now)
		}
		prev = &m.pendingIP[i]
		if !v.awaitOffer.IsZero() && now.Before(v.until) && m.links[v.via] == v.link &&
			v.link.conn.Context().Err() == nil && v.link.routing && v.link.multiHop {
			if v.link.routesAt.Equal(v.awaitOffer) && !advertised && slices.Contains(v.link.topologyIDs, v.origin) {
				keep = append(keep, v)
				if next.IsZero() || v.until.Before(next) {
					next = v.until
				}
				continue
			}
			// A new update must explicitly advertise this source as direct.
			if !slices.ContainsFunc(v.link.routePaths, func(path []string) bool { return len(path) == 2 && path[0] == v.via && path[1] == v.origin }) {
				m.s.cfg.Stats.meshInvalidated.Add(1)
				m.s.cfg.Stats.meshRejected.Add(1)
				m.s.cfg.Stats.drops.Add(1)
				continue
			}
			// The 60 ms budget applies to proving the offer, not to the
			// independent relay settling interval. Once proven on this exact
			// session, allow one bounded selection and publication turn.
			// Anchor to initial admission; repeated updates cannot refresh it.
			if advertised && v.out != nil && v.link.routesAt.After(v.awaitOffer) && v.link.routesAt.Before(v.until) {
				v.until = v.until.Add(meshRelaySettle + meshTransitPublish)
			}
			v.awaitOffer = time.Time{}
		}
		switch {
		case !now.Before(v.until) || !advertised:
			if !now.Before(v.until) {
				m.s.cfg.Stats.meshExpired.Add(1)
			} else {
				m.s.cfg.Stats.meshInvalidated.Add(1)
			}
			m.s.cfg.Stats.meshRejected.Add(1)
			m.s.cfg.Stats.drops.Add(1)
		case selected && v.out != nil && (v.releaseAt.IsZero() || now.Before(v.releaseAt)):
			// Let the control writer advertise the newly selected source
			// before releasing a complete batch onto the destination link.
			// Reuse the topology timer and never extend the expiry.
			if v.releaseAt.IsZero() {
				v.releaseAt = now.Add(meshTransitPublish)
			}
			if release.IsZero() || v.releaseAt.Before(release) {
				release = v.releaseAt
			}
			keep = append(keep, v)
			if next.IsZero() || v.until.Before(next) {
				next = v.until
			}
		case selected:
			if ready == nil {
				ready = make([]meshPendingIP, 0, len(m.pendingIP))
			}
			if v.extension > 0 && !now.Before(v.until.Add(-v.extension)) {
				m.s.cfg.Stats.meshLateMatch.Add(1)
			}
			ready = append(ready, v)
		default:
			v.releaseAt = time.Time{}
			keep = append(keep, v)
			if next.IsZero() || v.until.Before(next) {
				// Coalesce cleanup of a staggered burst. Route updates
				// still wake immediately and expiry is checked per packet.
				next = v.until
			}
		}
	}
	clear(m.pendingIP[len(keep):])
	m.pendingIP = keep
	m.pendingReap = next
	if !next.IsZero() {
		// Cleanup may lag expiry, never delivery. Admission still reaps
		// expired entries on pressure, and route changes wake immediately.
		slack := 8 * time.Millisecond
		if len(keep) >= 64 {
			slack = 32 * time.Millisecond
		}
		next = next.Add(slack)
	}
	if !release.IsZero() && release.Before(next) {
		next = release
	}
	m.mu.Unlock()
	if len(ready) == 0 {
		return next
	}
	// Keep per-packet reverse-path and policy checks, batching only the
	// final device submission. Never hold the mesh lock across TUN I/O.
	_, batched := m.s.dev.(packetBatchWriter)
	host := make([][]byte, 0, min(reliableBatchPackets, len(ready)))
	for len(ready) > 0 {
		v := ready[0]
		if v.out != nil {
			// Reuse one queue notification for a bounded contiguous run.
			n := 1
			for n < len(ready) && n < 12 && ready[n].out == v.out && ready[n].link == v.link && ready[n].origin == v.origin && ready[n].target == v.target {
				n++
			}
			m.releaseTransit(ready[:n], deliveryTime)
			ready = ready[n:]
			continue
		}
		ready = ready[1:]
		peer, ok := m.s.cfg.Mesh.member(v.via)
		src, dst, valid := ipv4(v.data, m.s.cfg.MTU)
		owner, known := m.s.cfg.Mesh.owner(src)
		expired := !deliveryTime().Before(v.until)
		if !ok || !peer.Relay || !valid || !known || owner.ID != v.origin || src != owner.IP || dst != m.s.cfg.Mesh.local().IP || expired {
			if expired {
				m.s.cfg.Stats.meshExpired.Add(1)
			} else {
				m.s.cfg.Stats.meshPolicy.Add(1)
			}
			m.s.cfg.Stats.meshRejected.Add(1)
			m.s.cfg.Stats.drops.Add(1)
			continue
		}
		m.s.receiveMeshPacket(peer, v.data, &host, v.link, false)
		if len(host) == cap(host) || !batched {
			m.s.deliverMeshHost(host)
			host = host[:0]
		}
	}
	m.s.deliverMeshHost(host)
	return next
}

// For a cost-only switch, the old reverse route can still be advertised and
// authenticated. Keep one receive-only entry for that exact previous path.
// It never participates in route selection, forwarding, or control traffic.
// Rebuilds must not extend its deadline or resurrect a withdrawn path.
type meshDrain struct {
	// Receive only, on a still-advertised dual-relay path. Does not
	// authorize outbound repair, a late tail notice, or additional packets.
	repairUntil  time.Time
	inboundTail  bool
	tailUntil    time.Time
	tailLeft     int
	link         *overlayLink
	via          string
	at, until    time.Time
	left         int
	path         []string
	selected     *overlayLink
	selectedPath []string
}

func (m *meshNetwork) updateDrainsLocked(next *meshRouteTable, now time.Time) {
	prev := m.routes.Load()
	if prev == nil {
		return
	}
	for id, d := range m.retiringDirect {
		r, ok := next.routes[id]
		if !ok || r.link != d.selected || !slices.Equal(r.path, d.path) || m.links[id] != d.direct || now.Sub(d.at) >= meshDrainTTL {
			delete(m.retiringDirect, id)
		}
	}
	for id, d := range m.drains {
		r, ok := next.routes[id]
		if !ok || r.link != d.selected || !slices.Equal(r.path, d.selectedPath) || r.link == d.link || !m.validInboundDrainLocked(id, d, now) {
			delete(m.drains, id)
		}
	}
	for id, r := range next.routes {
		old, ok := prev.routes[id]
		if !ok || old.next == r.next {
			continue
		}
		delete(m.drains, id)
		if old.hops == 1 && old.next == id && m.links[id] == old.link && old.link.multiHop && r.link.multiHop && r.hops > 1 {
			if m.retiringDirect == nil {
				m.retiringDirect = make(map[string]meshRetiredLink)
			}
			retired := meshRetiredLink{direct: old.link, selected: r.link, path: r.path, at: now}
			// One cost update can arrive as two publications: first
			// X->B->C becomes X->D->C, then X->B becomes X->D->C->B.
			// Bind the earlier drain to this exact transition. Mere time
			// proximity never establishes permission to replay a frame.
			if len(r.path) == 3 && r.path[2] == id {
				target := r.path[1]
				before, after := prev.routes[target], next.routes[target]
				d, exists := m.drains[target]
				if exists && d.link == old.link && d.via == id && len(d.path) == 2 &&
					d.selected == r.link && before.link == r.link && after.link == r.link &&
					slices.Equal(d.selectedPath, r.path[:2]) && slices.Equal(before.path, d.selectedPath) && slices.Equal(after.path, d.selectedPath) &&
					!now.Before(d.at) && now.Sub(d.at) <= 60*time.Millisecond && m.validDrainLocked(target, d, now) {
					retired.prefixAt = d.at
				}
			}
			m.retiringDirect[id] = retired
			old.link.notifyRetirement()
		}
		// The previous relay must still advertise the exact route. Allow
		// a multi-hop detour to drain after its direct link recovers.
		dualRelay := old.hops == 2 && r.hops == 2
		toDirect := old.hops >= 2 && r.hops == 1 && r.next == id
		// A detour may insert one authorized relay in front of the
		// original two-hop route. Require the entire old suffix, not
		// just the destination, so unrelated longer paths stay excluded.
		inserted := old.hops == 2 && r.hops == 3 && len(r.path) == 3 && r.path[0] == r.next && slices.Equal(r.path[1:], old.path)
		if !(dualRelay || toDirect || inserted) || !r.link.multiHop || !old.link.multiHop || !now.Before(old.expires) {
			continue
		}
		until := now.Add(meshDrainTTL)
		limit := meshDrainLimit
		// During direct recovery a three-hop detour may still carry a
		// delayed control interval of host UDP. Only extend the inbound
		// drain on measured impairment, never outbound repair eligibility.
		if toDirect && old.hops == 3 && m.slowHandoverLocked(r.link, id, now) {
			until = now.Add(meshHandoverTTL)
			limit = meshHandoverLimit
		}
		if old.expires.Before(until) {
			until = old.expires
		}
		d := meshDrain{at: now, link: old.link, via: old.next, until: until, left: limit, path: old.path, selected: r.link, selectedPath: r.path}
		if dualRelay {
			// A repaired datagram on an impaired old leg can arrive after
			// the normal forwarding cutoff. Fix the inbound deadline once at
			// selection, never on packet arrival or topology refresh.
			if old.link.quality.outgoing.Degraded || m.slowHandoverLocked(r.link, id, now) {
				d.repairUntil = now.Add(meshHandoverTTL)
				if old.expires.Before(d.repairUntil) {
					d.repairUntil = old.expires
				}
			}
			d.tailLeft = meshDrainLimit / 2
			d.tailUntil = now.Add(meshDrainTTL + meshDrainTTL/2)
			if old.expires.Before(d.tailUntil) {
				d.tailUntil = old.expires
			}
		}
		if !m.validDrainLocked(id, d, now) {
			continue
		}
		if m.drains == nil {
			m.drains = make(map[string]meshDrain)
		}
		m.drains[id] = d
		old.link.notifyRetirement()
	}
}

// The old writer may have gone quiet before QUIC detected a burst.
// One marker covers the entire outgoing sequence space on this link.
// Publish first. A queued probe guarantees a subsequent writer check,
// even if all slots are occupied by feedback. Wake an idle writer with
// a local nil token only when no probe is waiting.
const (
	meshPreSwitch uint32 = 1
	meshRetired   uint32 = 2
)

func (l *overlayLink) notifyRetirement() {
	if l.schedule != nil {
		l.schedule.gate.flushRetired()
	}
	l.requestTail(meshRetired)
}

// The selected session may still be active throughout settling. Only
// send an advisory marker under confirmed loss. No drain permission.
func meshSwitchCredit(m *meshQUICMetrics) bool {
	// The only extra write is a nine-byte witness on the authenticated
	// repair stream. QUIC still enforces its congestion window. Require
	// ACK progress since loss before using sub-MTU residual credit.
	window, flight := m.cwnd.Load(), m.inflight.Load()
	if flight >= window {
		return false
	}
	return window-flight > 1200 || (window-flight >= 192 && window >= 2400 && m.acked.Load() > m.lossACKs.Load())
}

func (l *overlayLink) prepareSwitch(now time.Time) {
	if l.meshQUIC != nil && meshRecentBurst(l.meshQUIC, now) && l.meshQUIC.consecutivePTO.Load() == 0 && meshSwitchCredit(l.meshQUIC) {
		l.requestTail(meshPreSwitch)
	}
}

func (l *overlayLink) requestTail(kind uint32) {
	if l.history == nil || !l.history.witness {
		return
	}
	// Upgrade a queued advisory in place. If the writer already took
	// it, publish a fresh wake for the actual retirement.
	for {
		old := l.retirementPending.Load()
		if old >= kind {
			return
		}
		if l.retirementPending.CompareAndSwap(old, kind) {
			if old != 0 {
				return
			}
			break
		}
	}
	if len(l.probes) == 0 {
		select {
		case l.probes <- nil:
		default:
		}
	}
}

// Sole writer. A delayed nil token may already have been serviced by
// another probe, so it must never mark an unrelated newer batch.
// A pre-switch token can win the select against an already queued batch.
// Let that batch run first and recheck once, without another wake or timer.
// The writer owns the returned flag. A retirement supersedes it.
func (l *overlayLink) consumeRetirement(seq uint64) bool {
	if l.retirementPending.Load() == 0 {
		return false
	}
	switch l.retirementPending.Swap(0) {
	case meshPreSwitch:
		if len(l.queue) != 0 {
			return true
		}
		l.history.hintTail(l, seq, time.Now(), true)
	case meshRetired:
		l.history.markTail(l, seq, time.Now())
	}
	return false
}

func (l *overlayLink) finishSwitchHint(seq uint64) {
	if l.retirementPending.Load() == 0 {
		l.history.hintTail(l, seq, time.Now(), true)
	}
}

// When the route reverses through the former downstream, split horizon
// withdraws our offer. Tell only that neighbor which authenticated direct
// sessions are still draining. This never advertises a forwarding path.
func (m *meshNetwork) retiringSourcesLocked(to *overlayLink, now time.Time) []string {
	var ids []string
	if !m.s.cfg.Mesh.local().Relay {
		return nil
	}
	for id, r := range m.retiringDirect {
		if r.selected == to && len(r.path) == 3 && r.path[2] == id && m.links[r.path[0]] == to &&
			r.direct != nil && r.direct.routing && m.links[id] == r.direct && r.direct.conn.Context().Err() == nil &&
			!now.Before(r.at) && now.Sub(r.at) < meshDrainTTL {
			ids = append(ids, id)
		}
	}
	// On recovery of the direct endpoint, this relay can switch
	// between two two-hop routes. The old offer disappears by split
	// horizon. Report only a live, validated drain to its new next hop.
	for id, d := range m.drains {
		if len(ids) >= 63 {
			break
		}
		if d.selected == to && len(d.path) == 2 && len(d.selectedPath) == 2 &&
			d.selectedPath[1] == id && m.links[d.selectedPath[0]] == to &&
			!now.Before(d.at) && now.Sub(d.at) < meshDrainTTL &&
			m.validInboundDrainLocked(id, d, now) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// A notice on the old session may preserve an existing handover only.
// A three-hop return requires withdrawal of the old offer. A two-hop
// return requires a direct neighbor listing. Silence revokes either.
func (m *meshNetwork) refreshInboundTailsLocked(l *overlayLink, tails []string) {
	for id, d := range m.drains {
		if d.link != l {
			continue
		}
		// Neither a late first notice nor a retransmission may renew
		// an expired or exhausted permission. Bind it to the exact
		// replacement path previously chosen at this destination.
		if len(d.path) == 3 && len(d.selectedPath) == 1 {
			// Preserve at most one short in-flight burst on a previously
			// selected three-hop path. No permission for relay or replay.
			if !d.inboundTail && slices.Contains(tails, id) {
				if capAt := d.at.Add(96 * time.Millisecond); d.until.After(capAt) {
					d.until = capAt
				}
				d.left = min(d.left, 32)
			}
			d.inboundTail = slices.Contains(tails, id) && !slices.ContainsFunc(l.routePaths, func(p []string) bool { return len(p) > 0 && p[len(p)-1] == id })
			m.drains[id] = d
			continue
		}
		d.inboundTail = (d.inboundTail || d.left > 0 && l.routesAt.Before(d.until)) &&
			len(d.path) == 2 && len(d.selectedPath) == 2 && d.path[0] == d.via && d.path[1] == id &&
			slices.Contains(tails, id) && slices.Contains(l.topologyIDs, id) &&
			!slices.ContainsFunc(l.routePaths, func(p []string) bool { return len(p) > 0 && p[len(p)-1] == id })
		m.drains[id] = d
	}
}

func (m *meshNetwork) validInboundDrainLocked(id string, d meshDrain, now time.Time) bool {
	// Only an authenticated notice after split-horizon withdrawal
	// permits the final half-window. Keep the outbound limits intact
	// and account for every packet already delivered before withdrawal.
	if d.inboundTail && !d.tailUntil.IsZero() {
		d.until = d.tailUntil
		d.left += d.tailLeft
	} else if !d.inboundTail && !now.Before(d.until) && now.Before(d.repairUntil) {
		// Require both original, live paths. A withdrawal cannot turn into
		// permission for a later offer or an unrelated replacement session.
		if len(d.path) != 2 || len(d.selectedPath) != 2 || d.selected == nil || d.selectedPath[1] != id ||
			d.path[0] != d.via || d.path[1] != id || m.links[d.selectedPath[0]] != d.selected ||
			!d.selected.routing || !d.selected.multiHop || d.selected.conn.Context().Err() != nil ||
			now.Sub(d.selected.routesAt) >= meshTopologyTTL ||
			!slices.ContainsFunc(d.selected.routePaths, func(p []string) bool { return slices.Equal(p, d.selectedPath) }) {
			return false
		}
		next, ok := m.s.cfg.Mesh.member(d.selectedPath[0])
		if !ok || !next.Relay {
			return false
		}
		d.until = d.repairUntil
	}
	return m.checkDrainLocked(id, d, now, d.inboundTail)
}

func (m *meshNetwork) validDrainLocked(id string, d meshDrain, now time.Time) bool {
	return m.checkDrainLocked(id, d, now, false)
}
func (m *meshNetwork) checkDrainLocked(id string, d meshDrain, now time.Time, inboundTail bool) bool {
	l := d.link
	if d.left <= 0 || !now.Before(d.until) || m.links[d.via] != l || !l.routing || l.conn.Context().Err() != nil || now.Sub(l.routesAt) >= meshTopologyTTL {
		return false
	}
	peer, ok := m.s.cfg.Mesh.member(d.via)
	if !ok || !peer.Relay {
		return false
	}
	if len(d.selectedPath) == 1 && (d.selectedPath[0] != id || m.links[id] != d.selected ||
		d.selected == nil || d.selected.conn.Context().Err() != nil) {
		return false
	}
	if len(d.selectedPath) == 3 {
		// Validate the added first hop again on every admission, including
		// a retry that arrives before the next route-table rebuild.
		first := d.selectedPath[0]
		added, known := m.s.cfg.Mesh.member(first)
		if !known || !added.Relay || first == id || first == d.via ||
			d.selected == nil || m.links[first] != d.selected || !d.selected.routing ||
			d.selected.conn.Context().Err() != nil || now.Sub(d.selected.routesAt) >= meshTopologyTTL ||
			!slices.Equal(d.selectedPath[1:], d.path) ||
			!slices.ContainsFunc(d.selected.routePaths, func(p []string) bool { return slices.Equal(p, d.selectedPath) }) {
			return false
		}
	}
	if inboundTail && len(d.selectedPath) == 1 && len(d.path) == 3 {
		return m.returnRelayLocked(d.path[1], now) && d.path[0] == d.via && d.path[2] == id &&
			l.multiHop && d.selected.multiHop && d.selected.routing && slices.Contains(l.topologyIDs, d.path[1])
	}
	if inboundTail && len(d.selectedPath) == 2 && len(d.path) == 2 && slices.Contains(l.topologyIDs, id) {
		next := d.selectedPath[0]
		member, known := m.s.cfg.Mesh.member(next)
		s := d.selected
		return known && member.Relay && s != nil && m.links[next] == s && s.routing && s.conn.Context().Err() == nil &&
			now.Sub(s.routesAt) < meshTopologyTTL && slices.ContainsFunc(s.routePaths, func(p []string) bool { return slices.Equal(p, d.selectedPath) })
	}
	for _, p := range l.routePaths {
		if len(p) >= 2 && p[0] == d.via && p[len(p)-1] == id && slices.Equal(p, d.path) {
			return true
		}
	}
	return false
}

// A remote middle hop may have no local access entry. Its signed
// advertisement confirms relay capability only. It never authorizes an
// adjacent connection or overrides a local denial.
func (m *meshNetwork) returnRelayLocked(id string, now time.Time) bool {
	cfg := m.s.cfg.Mesh
	member, listed := cfg.authorizedMember(id)
	if listed && !member.Relay {
		return false
	}
	a := cfg.addresses
	if a == nil {
		return listed
	}
	if !a.mu.TryLock() {
		return false
	}
	defer a.mu.Unlock()
	r := a.records[id]
	return r != nil && r.Relay && r.Expires > now.UnixNano()
}

func (m *meshNetwork) takeDrain(l *overlayLink, via, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.drains[id]
	if !ok || d.link != l || d.via != via || !m.validInboundDrainLocked(id, d, time.Now()) {
		return false
	}
	if r, ok := m.route(id); !ok || r.link != d.selected || !slices.Equal(r.path, d.selectedPath) || r.link == l {
		return false
	}
	if d.left > 0 {
		d.left--
	} else {
		d.tailLeft--
	}
	m.drains[id] = d
	m.s.cfg.Stats.meshDrained.Add(1)
	return true
}

// A NACK can arrive on an authenticated direct session just after the
// destination switched to a detour. Keep the old sequence on that session
// for deduplication. Never admit new sends or clients. Transit requires explicit feedback
// and a still-current direct ingress session.
type meshRetiredLink struct {
	direct, selected *overlayLink
	path             []string
	at               time.Time
	prefixAt         time.Time
}

func (f *meshHistoryFrame) repairAllowed(l *overlayLink, now time.Time) bool {
	return f.allowRequestedRepair(l, now, 0, false)
}

// Only explicit feedback supplies an ingress generation. Proactive copies
// cannot use the retired path for forwarded traffic.
func (f *meshHistoryFrame) allowRequestedRepair(l *overlayLink, now time.Time, ingress uint64, requested bool) bool {
	body := f.data[meshSmallHeader:]
	if meshStillAllowed(l, body) {
		return true
	}
	s := l.meshServer
	if s == nil || s.mesh == nil || !l.multiHop || l.history == nil {
		return false
	}
	m := s.mesh
	m.mu.Lock()
	defer m.mu.Unlock()
	id := l.meshNext
	d, ok := m.retiringDirect[id]
	if !ok || d.direct != l || m.links[id] != l || l.conn.Context().Err() != nil || now.Before(d.at) || now.Sub(d.at) >= meshDrainTTL || f.when.After(d.at) {
		return false
	}
	// An explicit gap was already queued on this exact direct session.
	// Permit only its first repair, never extend the post-switch deadline
	// or the receiver's replay window. Keep all route and source checks.
	if d.at.Sub(f.when) > meshDrainTTL && (!requested || !l.history.witness ||
		!f.lastRetry.IsZero() || f.requestedAt.IsZero() || f.requestedAt.Before(f.when) ||
		!f.requestedAt.Before(d.at) || now.Sub(f.requestedAt) >= meshDrainTTL ||
		now.Sub(f.when) >= meshHandoverTTL) {
		return false
	}
	r, ok := m.route(id)
	if !ok || r.link != d.selected || r.hops < 2 || !slices.Equal(r.path, d.path) {
		return false
	}
	local := s.cfg.Mesh.local()
	peer, ok := s.cfg.Mesh.member(id)
	if !ok {
		return false
	}
	for len(body) > 0 {
		n := int(binary.BigEndian.Uint16(body[2:]))
		p := body[:n:n]
		src, dst, valid := ipv4(p, s.cfg.MTU)
		if !valid || !meshSmallUDP(p) || dst != peer.IP {
			return false
		}
		if src != local.IP && !m.repairIngressLocked(l, src, ingress) {
			return false
		}
		body = body[n:]
	}
	l.meshQUIC.detourRepairs.Add(1)
	return true
}

// Only explicit feedback may drain a previous relay route. Preserve
// the entire original sequence on the same session. Never redirect a retry
// or replay a partial batch (the receiver deduplicates by sequence).
func (f *meshHistoryFrame) relayFeedbackAllowed(l *overlayLink, now time.Time) bool {
	s := l.meshServer
	if s == nil || s.mesh == nil || !l.multiHop || !l.routing || l.history == nil || l.allow == nil {
		return false
	}
	m := s.mesh
	m.mu.Lock()
	defer m.mu.Unlock()
	via := l.meshNext
	direct, ok := m.route(via)
	if !ok || m.links[via] != l || l.conn.Context().Err() != nil {
		return false
	}
	peer, ok := s.cfg.Mesh.member(via)
	if !ok || !peer.Relay {
		return false
	}
	local := s.cfg.Mesh.local()
	var target, second string
	for body := f.data[meshSmallHeader:]; len(body) > 0; {
		if len(body) < 28 {
			return false
		}
		n := int(binary.BigEndian.Uint16(body[2:]))
		if n < 28 || n > len(body) {
			return false
		}
		p := body[:n:n]
		body = body[n:]
		src, dst, valid := ipv4(p, s.cfg.MTU)
		if !valid || !meshSmallUDP(p) {
			return false
		}
		if src != local.IP {
			// Explicit feedback can cover both retired local traffic and
			// transit delivered to the peer itself. Never forward the latter
			// another hop or accept a replaced ingress session.
			// A direct destination can retire together with the relay
			// route below. Require the same publication and replacement
			// path for the entire frame, including this transit packet.
			if dst != peer.IP || !m.repairIngressLocked(l, src, f.ingressGeneration) {
				return false
			}
			continue
		}
		if dst == peer.IP {
			continue
		}
		dest, known := s.cfg.Mesh.owner(dst)
		if !known || dst != dest.IP || dest.ID == local.ID {
			return false
		}
		if target == "" || target == dest.ID {
			target = dest.ID
		} else if second == "" || second == dest.ID {
			second = dest.ID
		} else {
			return false
		}
	}
	// On C->B->A->D, a single sequence can contain packets for both
	// A and D. When D returns to direct, A must still be the exact
	// advertised prefix, or have its own drain to D from the same
	// publication. Do not generalize to unrelated destinations.
	if second != "" {
		if len(m.drains[second].path) == 3 {
			target, second = second, target
		}
		full := m.drains[target]
		if len(full.path) != 3 || full.path[1] != second || !slices.ContainsFunc(l.routePaths, func(p []string) bool { return slices.Equal(p, full.path[:2]) }) {
			return false
		}
		prefix, found := m.route(second)
		if !found {
			return false
		}
		if prefix.link == l {
			if prefix.hops != 2 || !slices.Equal(prefix.path, full.path[:2]) {
				return false
			}
		} else {
			old := m.drains[second]
			if old.link != l || old.via != via || !old.at.Equal(full.at) || !slices.Equal(old.path, full.path[:2]) ||
				old.selected != full.selected || prefix.link != old.selected || prefix.hops != 2 || prefix.next != target ||
				!slices.Equal(prefix.path, old.selectedPath) || !m.validDrainLocked(second, old, now) {
				return false
			}
			next, authorized := s.cfg.Mesh.member(target)
			if !authorized || !next.Relay || !prefix.link.routing || now.Sub(prefix.link.routesAt) >= meshTopologyTTL ||
				!slices.ContainsFunc(prefix.link.routePaths, func(p []string) bool { return slices.Equal(p, prefix.path) }) {
				return false
			}
		}
	}
	d, ok := m.drains[target]
	if !ok || target == "" || d.link != l || d.via != via || now.Before(d.at) || f.when.After(d.at) || now.Sub(d.at) >= meshDrainTTL || d.at.Sub(f.when) > meshDrainTTL || !m.validDrainLocked(target, d, now) {
		return false
	}
	// Both replacement paths must still share the same live first
	// hop. Separate publications require the recorded prefix transition.
	if direct.link != l || direct.hops != 1 {
		old, retired := m.retiringDirect[via]
		if !retired || old.direct != l || direct.hops < 2 ||
			direct.link != old.selected || old.selected != d.selected || !slices.Equal(direct.path, old.path) {
			return false
		}
		if !old.at.Equal(d.at) {
			if old.prefixAt.IsZero() || !old.prefixAt.Equal(d.at) ||
				len(old.path) != 3 || old.path[2] != via || !slices.Equal(old.path[:2], d.selectedPath) {
				return false
			}
			// A learned intermediate is authorized by its neighbor. Require
			// the full advertisement from our authorized first hop and
			// honor any local restriction on that intermediate.
			first, known := s.cfg.Mesh.member(old.path[0])
			next := direct.link
			if !known || !first.Relay || next == nil || m.links[first.ID] != next ||
				!next.routing || !next.multiHop || now.Sub(next.routesAt) > meshTopologyTTL ||
				!slices.ContainsFunc(next.routePaths, func(p []string) bool { return slices.Equal(p, old.path) }) ||
				slices.ContainsFunc(s.cfg.Mesh.accessMembers(), func(n MeshMember) bool { return n.ID == target && !n.Relay }) {
				return false
			}
		}
	}
	r, ok := m.route(target)
	// A former three-hop path is eligible only on return to the
	// destination itself, with both relay identities still authorized.
	if len(d.path) != 2 {
		if len(d.path) != 3 || !ok || r.hops != 1 || r.next != target || m.links[target] != r.link || direct.link != l || direct.hops != 1 {
			return false
		}
		middle, known := s.cfg.Mesh.member(d.path[1])
		if !known || !middle.Relay || middle.ID == via || middle.ID == target || middle.ID == local.ID {
			return false
		}
	}
	return ok && r.link == d.selected && r.link != l && slices.Equal(r.path, d.selectedPath) && r.link.conn.Context().Err() == nil
}

// Require the same direct host session that provided this transit packet.
// A zero generation also covers mixed or unknown ingress sessions.
func (m *meshNetwork) repairIngressLocked(out *overlayLink, src netip.Addr, generation uint64) bool {
	cfg := m.s.cfg.Mesh
	local := cfg.local()
	if generation == 0 || !local.Relay || !out.routing {
		return false
	}
	origin, known := cfg.owner(src)
	if !known || origin.IP != src || origin.ID == out.meshNext || origin.ID == local.ID {
		return false
	}
	back, ok := m.route(origin.ID)
	return ok && back.hops == 1 && back.next == origin.ID && back.link != nil && back.link != out &&
		m.links[origin.ID] == back.link && back.link.routing && back.link.trafficGeneration == generation &&
		back.link.conn.Context().Err() == nil
}

// A stale route, withdrawn offer or replaced session must never turn a
// quarantined packet into transit traffic. Do not use inbound drain permits.
func (m *meshNetwork) releaseTransit(run []meshPendingIP, clock func() time.Time) {
	m.mu.Lock()
	first := run[0]
	cfg := m.s.cfg.Mesh
	peer, ok := cfg.member(first.via)
	back, selected := m.route(first.origin)
	fwd, live := m.route(first.target)
	now := clock()
	allowed := ok && peer.Relay && cfg.local().Relay &&
		selected && back.link == first.link && back.next == first.via && back.hops == 2 &&
		live && fwd.hops == 1 && fwd.next == first.target && fwd.link == first.out && m.links[first.target] == first.out &&
		first.out.routing && first.out.multiHop && meshDisjoint(back, fwd) &&
		m.advertisedLocked(first.link, first.via, first.origin, now)
	stats := m.s.cfg.Stats
	burst := meshRelayBurst{at: now}
	sent := 0
	for _, v := range run {
		src, dst, valid := ipv4(v.data, m.s.cfg.MTU)
		owner, known := cfg.owner(src)
		dest, found := cfg.owner(dst)
		expired := !clock().Before(v.until)
		if !allowed || expired || !valid || !known || !found || owner.ID != v.origin || src != owner.IP || dest.ID != v.target || dst != dest.IP {
			if expired {
				stats.meshExpired.Add(1)
			} else {
				stats.meshPolicy.Add(1)
			}
			stats.meshRejected.Add(1)
			stats.drops.Add(1)
			continue
		}
		// Only small UDP is admitted, so enqueue is nonblocking. A full
		// queue counts its own drop and must not count as a release.
		burst.queued = false
		if !v.out.enqueuePacket(v.data, true, nil, 0, v.via, true, v.link, &burst) {
			stats.drops.Add(1)
		} else if burst.queued {
			sent++
		}
	}
	m.mu.Unlock()
	if sent > 0 {
		stats.meshReleased.Add(uint64(sent))
		stats.meshTransitReleased.Add(uint64(sent))
		stats.meshTransitNotifies.Add(1)
		first.out.notifyQueue(burst.urgent, true, true)
	}
}
