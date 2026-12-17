package vpn

import (
	"bytes"
	"encoding/binary"
	"slices"
	"time"
)

// A relay can learn the preferred path before the final host. Quarantine
// only datagrams for this host; never forward or inject on an alternate
// path until it actually wins the normal reverse route check.
// Cost changes propagate over a separate control stream. Allow a delayed
// update to catch up without adding latency to traffic on the selected path.
// The previous path also has to drain batches already queued at the relay.
const (
	meshHandoverTTL = 240 * time.Millisecond
	meshDrainTTL    = 320 * time.Millisecond
	// Allow a 320 packet/s flow to drain for the full transition
	// interval plus a final batch. Both caps remain hard limits.
	meshHandoverLimit = 96
	meshDrainLimit    = 128
)

type meshPendingIP struct {
	link        *overlayLink
	origin, via string
	until       time.Time
	data        []byte
}

func (m *meshNetwork) signalHandoverLocked() {
	select {
	case m.routeWake <- struct{}{}:
	default:
	}
}

func (m *meshNetwork) holdIP(l *overlayLink, via, origin string, p []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if l == nil || m.links[via] != l || !l.multiHop || !l.routing || len(m.pendingIP) >= meshHandoverLimit || now.Sub(l.routesAt) > meshTopologyTTL {
		return false
	}
	for _, path := range l.routePaths {
		if len(path) < 2 || path[0] != via || path[len(path)-1] != origin {
			continue
		}
		m.s.cfg.Stats.meshHeld.Add(1)
		m.pendingIP = append(m.pendingIP, meshPendingIP{l, origin, via, now.Add(meshHandoverTTL), bytes.Clone(p)})
		if len(m.pendingIP) == 1 {
			m.signalHandoverLocked()
		}
		return true
	}
	return false
}

// One timer on the topology watcher only while there are pending packets.
// Rebuilds trigger immediate rechecks. Never write to TUN under the mesh lock.
func (m *meshNetwork) drainHandover(now time.Time) time.Time {
	m.mu.Lock()
	var next time.Time
	var ready []meshPendingIP
	keep := m.pendingIP[:0]
	for _, v := range m.pendingIP {
		r, ok := m.route(v.origin)
		switch {
		case !now.Before(v.until) || !ok || m.links[v.via] != v.link || v.link.conn.Context().Err() != nil:
			m.s.cfg.Stats.meshRejected.Add(1)
			m.s.cfg.Stats.drops.Add(1)
		case r.link == v.link && r.next == v.via:
			ready = append(ready, v)
		default:
			keep = append(keep, v)
			if next.IsZero() {
				next = v.until
			}
		}
	}
	clear(m.pendingIP[len(keep):])
	m.pendingIP = keep
	m.mu.Unlock()
	if len(ready) == 0 {
		return next
	}
	// Keep per-packet reverse-path and policy checks, batching only the
	// final device submission. Never hold the mesh lock across TUN I/O.
	_, batched := m.s.dev.(packetBatchWriter)
	host := make([][]byte, 0, min(reliableBatchPackets, len(ready)))
	for _, v := range ready {
		peer, ok := m.s.cfg.Mesh.member(v.via)
		src, dst, valid := ipv4(v.data, m.s.cfg.MTU)
		owner, known := m.s.cfg.Mesh.owner(src)
		if !ok || !peer.Relay || !valid || !known || owner.ID != v.origin || src != owner.IP || dst != m.s.cfg.Mesh.local().IP || !time.Now().Before(v.until) {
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
		if !ok || r.link != d.selected || !slices.Equal(r.path, d.selectedPath) || r.link == d.link || !m.validDrainLocked(id, d, now) {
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
			m.retiringDirect[id] = meshRetiredLink{old.link, r.link, r.path, now}
		}
		// The previous relay must still advertise the exact route. Allow
		// a multi-hop detour to drain after its direct link recovers.
		dualRelay := old.hops == 2 && r.hops == 2
		toDirect := old.hops >= 2 && r.hops == 1 && r.next == id
		if !(dualRelay || toDirect) || !r.link.multiHop || !old.link.multiHop || !now.Before(old.expires) {
			continue
		}
		until := now.Add(meshDrainTTL)
		if old.expires.Before(until) {
			until = old.expires
		}
		d := meshDrain{at: now, link: old.link, via: old.next, until: until, left: meshDrainLimit, path: old.path, selected: r.link, selectedPath: r.path}
		if !m.validDrainLocked(id, d, now) {
			continue
		}
		if m.drains == nil {
			m.drains = make(map[string]meshDrain)
		}
		m.drains[id] = d
	}
}

func (m *meshNetwork) validDrainLocked(id string, d meshDrain, now time.Time) bool {
	l := d.link
	if d.left <= 0 || !now.Before(d.until) || m.links[d.via] != l || !l.routing || l.conn.Context().Err() != nil || now.Sub(l.routesAt) >= meshTopologyTTL {
		return false
	}
	peer, ok := m.s.cfg.Mesh.member(d.via)
	if !ok || !peer.Relay {
		return false
	}
	for _, p := range l.routePaths {
		if len(p) >= 2 && p[0] == d.via && p[len(p)-1] == id && slices.Equal(p, d.path) {
			return true
		}
	}
	return false
}

func (m *meshNetwork) takeDrain(l *overlayLink, via, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.drains[id]
	if !ok || d.link != l || d.via != via || !m.validDrainLocked(id, d, time.Now()) {
		return false
	}
	if r, ok := m.route(id); !ok || r.link != d.selected || !slices.Equal(r.path, d.selectedPath) || r.link == l {
		return false
	}
	d.left--
	m.drains[id] = d
	m.s.cfg.Stats.meshDrained.Add(1)
	return true
}

// A NACK can arrive on an authenticated direct session just after the
// destination switched to a detour. Keep the old sequence on that session
// for deduplication. Never admit new sends, clients or transit packets.
type meshRetiredLink struct {
	direct, selected *overlayLink
	path             []string
	at               time.Time
}

func (f *meshHistoryFrame) repairAllowed(l *overlayLink, now time.Time) bool {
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
	if !ok || d.direct != l || m.links[id] != l || l.conn.Context().Err() != nil || now.Before(d.at) || now.Sub(d.at) >= meshDrainTTL || f.when.After(d.at) || d.at.Sub(f.when) > meshDrainTTL {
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
		if !valid || !meshSmallUDP(p) || src != local.IP || dst != peer.IP {
			return false
		}
		body = body[n:]
	}
	l.meshQUIC.detourRepairs.Add(1)
	return true
}

// Only an explicit gap request may drain an old two-hop route. Preserve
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
	var target string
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
		if !valid || !meshSmallUDP(p) || src != local.IP {
			return false
		}
		if dst == peer.IP {
			continue
		}
		dest, known := s.cfg.Mesh.owner(dst)
		if !known || dst != dest.IP || dest.ID == local.ID || target != "" && target != dest.ID {
			return false
		}
		target = dest.ID
	}
	d, ok := m.drains[target]
	if !ok || target == "" || d.link != l || d.via != via || len(d.path) != 2 || now.Before(d.at) || f.when.After(d.at) || d.at.Sub(f.when) > meshDrainTTL || !m.validDrainLocked(target, d, now) {
		return false
	}
	// If the relay itself also moved, require both old routes to have
	// retired in the same table publication. Both replacement paths
	// must still be selected and share the same live first hop.
	if direct.link != l || direct.hops != 1 {
		old, retired := m.retiringDirect[via]
		if !retired || old.direct != l || !old.at.Equal(d.at) || direct.hops < 2 ||
			direct.link != old.selected || old.selected != d.selected || !slices.Equal(direct.path, old.path) {
			return false
		}
	}
	r, ok := m.route(target)
	return ok && r.link == d.selected && r.link != l && slices.Equal(r.path, d.selectedPath) && r.link.conn.Context().Err() == nil
}
