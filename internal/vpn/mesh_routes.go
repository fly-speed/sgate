package vpn

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// Paths are immutable, bounded and never contain the local identity. Only an
// explicitly trusted adjacent relay may advertise transit reachability.
const meshMaxHops = 8

// Include one forwarding cost per intermediate node. Equivalent to a
// positive constant per edge minus a path-independent constant, so the
// reverse path and all subpaths retain the same ordering.
const meshTransitCost = 55

// Wire observations align with the edges of an advertised path. They are
// Cost ranks already authorized paths. State and age are display only.
type meshHopState struct {
	Cost      int    `json:"cost,omitempty"`
	Transport string `json:"transport,omitempty"`
	State     string `json:"state"`
	AgeMS     int64  `json:"age_ms,omitempty"`
}
type MeshHopSnapshot struct {
	Cost      int    `json:"cost,omitempty"`
	From      string `json:"from"`
	To        string `json:"to"`
	Transport string `json:"transport,omitempty"`
	State     string `json:"state"`
	Source    string `json:"source"`
	AgeMS     int64  `json:"age_ms"`
}
type meshRoute struct {
	cost, firstCost int
	link            *overlayLink
	next            string
	hops            int
	path            []string
	expires         time.Time
	observations    []meshHopState
	observedAt      time.Time
}
type meshRouteTable struct{ routes map[string]meshRoute }

const meshTopologyTTL = 15 * time.Second

func (m *MeshConfig) routingMembers() []MeshMember {
	nodes := append([]MeshMember(nil), m.accessMembers()...)
	if m.addresses != nil {
		seen := map[string]bool{}
		for _, n := range nodes {
			seen[n.ID] = true
		}
		for _, n := range m.addresses.table.Load().members {
			if !seen[n.ID] {
				nodes = append(nodes, n)
			}
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	return nodes
}
func (m *MeshConfig) legacyRoutingMembers() []MeshMember {
	nodes := append([]MeshMember(nil), m.Members...)
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	return nodes
}
func (m *MeshConfig) routingHash() string {
	type identity struct {
		ID    string
		IP    netip.Addr
		Pool  netip.Prefix
		Relay bool
	}
	var records []identity
	for _, n := range m.legacyRoutingMembers() {
		if m.addresses != nil {
			records = append(records, identity{ID: n.ID})
		} else {
			records = append(records, identity{n.ID, n.IP, n.Pool, n.Relay})
		}
	}
	b, _ := json.Marshal(records)
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}
func (m *MeshConfig) member(id string) (MeshMember, bool) {
	for _, n := range m.accessMembers() {
		if n.ID == id {
			if m.addresses != nil {
				if n.ID == m.ID {
					return m.local(), true
				}
				for _, learned := range m.addresses.table.Load().members {
					if learned.ID == id {
						return learned, true
					}
				}
			}
			return n, true
		}
	}
	if m.addresses != nil {
		for _, learned := range m.addresses.table.Load().members {
			if learned.ID == id {
				return learned, true
			}
		}
	}
	return MeshMember{}, false
}

// Called while the mesh lock is held. Legacy bitmaps use only the stable
// configured membership order; discovered identities never shift their bits.
func (m *meshNetwork) hasNeighbor(l *overlayLink, id string) bool {
	if l.namedRouting {
		for _, n := range l.topologyIDs {
			if n == id {
				return true
			}
		}
		return false
	}
	for index, n := range m.s.cfg.Mesh.legacyRoutingMembers() {
		if n.ID == id {
			return l.topology&(uint64(1)<<index) != 0
		}
	}
	return false
}

// Equal-hop paths must agree in both directions for strict reverse-path
// validation. Compare sorted undirected edges: reversing a path preserves
// its key, and adding a common prefix or suffix preserves the first unequal
// edge. Thus each hop also selects the same subpath. Paths are simple and
// bounded by meshMaxHops, so different paths cannot have the same edge set.
func meshPathLess(local string, a, b []string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	type edge struct{ low, high string }
	compare := func(x, y edge) int {
		if x.low != y.low {
			return cmp.Compare(x.low, y.low)
		}
		return cmp.Compare(x.high, y.high)
	}
	key := func(path []string, buf *[meshMaxHops]edge) []edge {
		prev := local
		for i, id := range path {
			buf[i] = edge{min(prev, id), max(prev, id)}
			prev = id
		}
		edges := buf[:len(path)]
		slices.SortFunc(edges, compare)
		return edges
	}
	var left, right [meshMaxHops]edge
	return slices.CompareFunc(key(a, &left), key(b, &right), compare) < 0
}

// Called with m.mu held; data forwarding reads the immutable table atomically.
func (m *meshNetwork) rebuildRoutesLocked() {
	nodes := m.s.cfg.Mesh.routingMembers()
	prev := m.routes.Load()
	var incumbents map[string]meshRoute
	table := &meshRouteTable{routes: make(map[string]meshRoute, len(nodes))}
	for id, l := range m.links {
		if l.conn.Context().Err() == nil {
			cost := l.quality.edgeCost()
			table.routes[id] = meshRoute{cost: cost, firstCost: cost, link: l, next: id, hops: 1, path: []string{id}}
		}
	}
	now := time.Now()
	for _, via := range nodes {
		l := m.links[via.ID]
		resolved, _ := m.s.cfg.Mesh.member(via.ID)
		if !resolved.Relay || l == nil || !l.routing || l.conn.Context().Err() != nil {
			continue
		}
		offer := func(path []string, expires time.Time, observations []meshHopState, observedAt time.Time) {
			if len(path) < 2 || len(path) > meshMaxHops || slices.Contains(path, m.s.cfg.Mesh.ID) {
				return
			}
			dst := path[len(path)-1]
			if _, known := m.s.cfg.Mesh.member(dst); !known {
				return
			}
			first := l.quality.edgeCost()
			cost := first
			for i := 1; i < len(path); i++ {
				c := meshDefaultCost
				if i-1 < len(observations) {
					c = meshEdgeCost(observations[i-1].Cost)
				}
				cost += c + meshTransitCost
			}
			// Keep only freshly validated offers for the current two-hop path.
			// A withdrawn advertisement or replaced session must never be pinned.
			if prev != nil && len(path) == 2 && l.multiHop && first < meshMaxCost && l.quality.peer.Seq > 0 {
				if old, ok := prev.routes[dst]; ok && old.link == l && old.hops == 2 && old.next == via.ID && now.Before(old.expires) {
					if incumbents == nil {
						incumbents = make(map[string]meshRoute)
					}
					old.cost, old.firstCost, old.expires = cost, first, expires
					old.observations, old.observedAt = observations, observedAt
					incumbents[dst] = old
				}
			}
			r, exists := table.routes[dst]
			// The direct entry was installed only from a live authenticated
			// session. Never pin a previous next hop or bypass relay checks.
			if exists && r.hops == 1 && r.link.preferDirect {
				return
			}
			if exists && (r.cost < cost || r.cost == cost && !meshPathLess(m.s.cfg.Mesh.ID, path, r.path)) {
				return
			}
			table.routes[dst] = meshRoute{cost: cost, firstCost: first, link: l, next: via.ID, hops: len(path), path: append([]string(nil), path...), expires: expires, observations: observations, observedAt: observedAt}
		}
		if l.multiHop {
			if now.Sub(l.routesAt) > meshTopologyTTL {
				continue
			}
			for i, path := range l.routePaths {
				var info []meshHopState
				if i < len(l.routeDetails) {
					info = l.routeDetails[i]
				}
				offer(path, l.routesAt.Add(meshTopologyTTL), info, l.routesAt)
			}
		} else if now.Sub(l.topologyAt) <= meshTopologyTTL {
			for _, dst := range nodes {
				if dst.ID != m.s.cfg.Mesh.ID && m.hasNeighbor(l, dst.ID) {
					offer([]string{via.ID, dst.ID}, l.topologyAt.Add(meshTopologyTTL), nil, l.topologyAt)
				}
			}
		}
	}
	m.settleRelayCostsLocked(table, incumbents, now)
	m.updateDrainsLocked(table, now)
	m.routes.Store(table)
	// Only report changes of next hop. A connection event alone cannot
	// distinguish metric-driven detours from loss of the direct session.
	if prev != nil {
		for id, r := range table.routes {
			old := prev.routes[id]
			if old.next == r.next || old.next == "" || (old.hops != 1 && r.hops != 1) {
				continue
			}
			direct := 0
			if l := m.links[id]; l != nil && l.conn.Context().Err() == nil {
				direct = l.quality.edgeCost()
			}
			log.Printf("mesh route node=%q dst=%q from=%q to=%q direct_cost=%d selected_cost=%d", m.s.cfg.Mesh.ID, id, old.next, r.next, direct, r.cost)
		}
	}
	m.startup.Lock()
	waiting := len(m.startup.entries) > 0
	m.startup.Unlock()
	if waiting || len(m.pendingIP) > 0 {
		m.signalRouteWatcher()
	}
}
func (m *meshNetwork) route(id string) (meshRoute, bool) {
	table := m.routes.Load()
	if table == nil {
		return meshRoute{}, false
	}
	r, ok := table.routes[id]
	return r, ok && r.link.conn.Context().Err() == nil && (r.expires.IsZero() || time.Now().Before(r.expires))
}
func (m *meshNetwork) publishTopology() {
	// Concurrent heartbeat, cost and membership changes can publish to the
	// same control queue. Order snapshot construction through enqueue so a
	// delayed older path list cannot overwrite a newer advertisement.
	// Packet forwarding never takes this lock.
	m.publishMu.Lock()
	m.mu.Lock()
	var bits uint64
	for i, n := range m.s.cfg.Mesh.legacyRoutingMembers() {
		if l := m.links[n.ID]; l != nil && l.routing && l.conn.Context().Err() == nil {
			bits |= uint64(1) << i
		}
	}
	var links []*overlayLink
	var ids []string
	for id, l := range m.links {
		if l.conn.Context().Err() != nil {
			continue
		}
		links = append(links, l)
		if l.routing {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	m.rebuildRoutesLocked()
	m.mu.Unlock()
	for _, l := range links {
		if l.multiHop {
			paths, details := m.pathAdvertisements(l)
			m.mu.Lock()
			metric := l.quality.outgoing
			tails := m.retiringSourcesLocked(l, time.Now())
			m.mu.Unlock()
			_ = l.control(peerMessage{Kind: "mesh-routes-v3", MeshMetric: &metric, MeshDraining: tails, MeshPaths: paths, MeshPathDetails: details, MeshNeighborIDs: ids})
		} else if l.namedRouting {
			_ = l.control(peerMessage{Kind: "mesh-topology-v2", MeshNeighborIDs: ids})
		} else if l.routing {
			_ = l.control(peerMessage{Kind: "mesh-topology", MeshNeighbors: bits})
		}
	}
	m.publishMu.Unlock()
	m.publishAddresses(links)
}
func (m *meshNetwork) watchTopology(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var timeout <-chan time.Time
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.routeWake:
		case <-timeout:
		case now := <-ticker.C:
			m.refreshQuality(now)
			m.publishTopology()
			continue
		}
		timeout = nil
		timer.Stop()
		m.mu.Lock()
		backlog := m.markBacklogsLocked(time.Now())
		due := m.nextRelayChangeLocked()
		m.mu.Unlock()
		if backlog || (!due.IsZero() && !time.Now().Before(due)) {
			m.publishTopology()
			m.mu.Lock()
			due = m.nextRelayChangeLocked()
			m.mu.Unlock()
		}
		next := m.drainHandover(time.Now())
		if start := m.drainStart(time.Now()); !start.IsZero() && (next.IsZero() || start.Before(next)) {
			next = start
		}
		if !due.IsZero() && (next.IsZero() || due.Before(next)) {
			next = due
		}
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			timeout = timer.C
		}
	}
}
func (m *meshNetwork) receiveTopology(l *overlayLink, bits uint64) error {
	if !l.routing || l.namedRouting {
		return errors.New("mesh routing was not negotiated")
	}
	if len(m.s.cfg.Mesh.Members) < 64 && bits>>len(m.s.cfg.Mesh.Members) != 0 {
		return errors.New("unknown mesh topology member")
	}
	m.mu.Lock()
	l.topology, l.topologyAt = bits, time.Now()
	m.rebuildRoutesLocked()
	m.mu.Unlock()
	return nil
}

func (m *meshNetwork) receiveNamedTopology(l *overlayLink, ids []string) error {
	if !l.routing || !l.namedRouting || len(ids) > 63 {
		return errors.New("invalid named mesh topology")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if len(id) > 253 || !meshProbeIdentity.MatchString(id) || seen[id] {
			return errors.New("invalid named mesh topology identity")
		}
		seen[id] = true
	}
	m.mu.Lock()
	l.topologyIDs, l.topologyAt = append([]string(nil), ids...), time.Now()
	m.rebuildRoutesLocked()
	m.mu.Unlock()
	return nil
}

// Split horizon: never advertise a path back to any node already on it.
func (m *meshNetwork) pathsFor(to *overlayLink) [][]string {
	paths, _ := m.pathAdvertisements(to)
	return paths
}
func (r meshRoute) hopStates(now time.Time) []meshHopState {
	out := make([]meshHopState, r.hops)
	for i := range out {
		if i == 0 {
			out[i] = meshHopState{Cost: r.firstCost, Transport: r.link.wire, State: "connected"}
			if r.link.conn.Context().Err() != nil {
				out[i].State = "disconnected"
			}
		} else if i-1 < len(r.observations) {
			out[i] = r.observations[i-1]
			if !r.observedAt.IsZero() {
				out[i].AgeMS += max(int64(0), now.Sub(r.observedAt).Milliseconds())
			}
			if out[i].AgeMS >= meshTopologyTTL.Milliseconds() {
				out[i].State = "stale"
			}
		} else {
			out[i].State = "unknown"
		}
	}
	return out
}
func (m *meshNetwork) pathAdvertisements(to *overlayLink) ([][]string, [][]meshHopState) {
	table := m.routes.Load()
	if table == nil || !m.s.cfg.Mesh.local().Relay {
		return nil, nil
	}
	m.mu.Lock()
	target := ""
	for id, l := range m.links {
		if l == to {
			target = id
			break
		}
	}
	m.mu.Unlock()
	type entry struct {
		path    []string
		details []meshHopState
	}
	var entries []entry
	now := time.Now()
	for _, r := range table.routes {
		if len(r.path) == 0 || len(r.path) >= meshMaxHops || slices.Contains(r.path, target) || r.link.conn.Context().Err() != nil || !r.expires.IsZero() && !now.Before(r.expires) {
			continue
		}
		if r.hops > 1 && !r.link.multiHop {
			continue
		}
		entries = append(entries, entry{append([]string{m.s.cfg.Mesh.ID}, r.path...), r.hopStates(now)})
	}
	sort.Slice(entries, func(i, j int) bool {
		return strings.Join(entries[i].path, "\x00") < strings.Join(entries[j].path, "\x00")
	})
	var paths [][]string
	var details [][]meshHopState
	for _, e := range entries {
		paths = append(paths, e.path)
		details = append(details, e.details)
	}
	return paths, details
}
func validMeshHop(h meshHopState) bool {
	return (h.Transport == "" || h.Transport == "quic" || h.Transport == "udp" || h.Transport == "tcp" || h.Transport == "wss") &&
		(h.State == "connected" || h.State == "disconnected" || h.State == "unknown" || h.State == "stale") && h.AgeMS >= 0 && h.AgeMS <= int64(24*time.Hour/time.Millisecond)
}
func sameMeshRoutes(a, b *meshRouteTable) bool {
	if a == nil || b == nil {
		return a == b
	}
	if len(a.routes) != len(b.routes) {
		return false
	}
	for id, r := range a.routes {
		q, ok := b.routes[id]
		if !ok || r.link != q.link || r.cost != q.cost || !slices.Equal(r.path, q.path) {
			return false
		}
	}
	return true
}
func (m *meshNetwork) receivePathRoutes(l *overlayLink, paths [][]string, neighbors ...[]string) error {
	return m.receivePathRouteDetails(l, paths, nil, neighbors...)
}
func (m *meshNetwork) receivePathRouteDetails(l *overlayLink, paths [][]string, details [][]meshHopState, neighbors ...[]string) error {
	return m.receiveWeightedRoutes(l, paths, details, nil, neighbors...)
}
func (m *meshNetwork) receiveWeightedRoutes(l *overlayLink, paths [][]string, details [][]meshHopState, metric *meshMetric, neighbors ...[]string) error {
	return m.receiveRouteUpdate(l, nil, paths, details, metric, neighbors...)
}
func (m *meshNetwork) receiveRouteUpdate(l *overlayLink, tails []string, paths [][]string, details [][]meshHopState, metric *meshMetric, neighbors ...[]string) error {
	if len(tails) > 63 {
		return errors.New("too many mesh draining sources")
	}
	for i, id := range tails {
		if len(id) > 253 || !meshProbeIdentity.MatchString(id) || slices.Contains(tails[:i], id) {
			return errors.New("invalid mesh draining source")
		}
	}
	if !l.multiHop || len(paths) > 63 {
		return errors.New("invalid multi-hop mesh routes")
	}
	if len(neighbors) > 0 {
		if len(neighbors[0]) > 63 {
			return errors.New("too many mesh neighbors")
		}
		seen := map[string]bool{}
		for _, id := range neighbors[0] {
			if len(id) > 253 || !meshProbeIdentity.MatchString(id) || seen[id] {
				return errors.New("invalid mesh neighbor")
			}
			seen[id] = true
		}
	}
	m.mu.Lock()
	sender := ""
	for id, link := range m.links {
		if link == l {
			sender = id
			break
		}
	}
	if sender == "" {
		m.mu.Unlock()
		return errors.New("unknown mesh route sender")
	}
	seenDest := map[string]bool{}
	var accepted [][]string
	var acceptedDetails [][]meshHopState
	for index, path := range paths {
		if len(path) < 2 || len(path) > meshMaxHops || path[0] != sender {
			m.mu.Unlock()
			return errors.New("invalid mesh route path")
		}
		seen := map[string]bool{}
		for _, id := range path {
			if len(id) > 253 || !meshProbeIdentity.MatchString(id) || seen[id] {
				m.mu.Unlock()
				return errors.New("cyclic or invalid mesh route path")
			}
			seen[id] = true
		}
		dst := path[len(path)-1]
		if seenDest[dst] {
			m.mu.Unlock()
			return errors.New("duplicate mesh route destination")
		}
		seenDest[dst] = true
		// A stale update during convergence is harmless and must not close a link.
		if !seen[m.s.cfg.Mesh.ID] {
			accepted = append(accepted, append([]string(nil), path...))
			var info []meshHopState
			if len(details) == len(paths) && len(details[index]) == len(path)-1 {
				good := true
				for _, hop := range details[index] {
					if !validMeshHop(hop) {
						good = false
						break
					}
				}
				if good {
					info = append([]meshHopState(nil), details[index]...)
				}
			}
			acceptedDetails = append(acceptedDetails, info)
		}
	}
	old := m.routes.Load()
	l.quality.receive(metric, m.s.cfg.Mesh.ID < sender, time.Now())
	l.routePaths, l.routesAt = accepted, time.Now()
	l.routeDetails = acceptedDetails
	l.topologyAt = l.routesAt
	l.topologyIDs = []string{m.s.cfg.Mesh.ID}
	for _, path := range accepted {
		if len(path) == 2 {
			l.topologyIDs = append(l.topologyIDs, path[1])
		}
	}
	if len(neighbors) > 0 {
		l.topologyIDs = append([]string(nil), neighbors[0]...)
	}
	m.refreshInboundTailsLocked(l, tails)
	m.rebuildRoutesLocked()
	changed := !sameMeshRoutes(old, m.routes.Load())
	m.mu.Unlock()
	if changed {
		m.publishTopology()
	}
	return nil
}

func (m *meshNetwork) forwardControl(from MeshMember, msg peerMessage) error {
	inner := msg.MeshForward
	origin, known := m.s.cfg.Mesh.member(msg.MeshOrigin)
	destination, exists := m.s.cfg.Mesh.member(msg.MeshDestination)
	if !known || !exists || inner == nil || inner.MeshForward != nil || origin.ID == destination.ID {
		return errors.New("invalid mesh transit envelope")
	}
	switch inner.Kind {
	case "request", "grant", "signal":
		// Discovery addresses its prewarm request to the remote gateway,
		// which may be outside that node's client pool. The originating
		// client, relay permissions and full path still require validation.
		gatewayHint := inner.Kind == "request" && inner.Prewarm && destination.IP.Is4() && inner.To == destination.IP
		if !origin.Pool.Contains(inner.Peer.IP) || (!gatewayHint && !destination.Pool.Contains(inner.To)) {
			return errors.New("invalid transit source or destination")
		}
	case "revoke":
		if inner.Peer.IP != origin.IP {
			return errors.New("invalid transit revocation")
		}
	default:
		return errors.New("unsupported transit control message")
	}
	visited := msg.MeshVisited
	if len(visited) > 0 {
		if len(visited) > meshMaxHops || msg.MeshHopLimit <= 0 || msg.MeshHopLimit > meshMaxHops || len(visited)+msg.MeshHopLimit != meshMaxHops+1 || visited[0] != origin.ID || visited[len(visited)-1] != from.ID {
			return errors.New("invalid transit hop budget or path")
		}
		seen := map[string]bool{}
		for _, id := range visited {
			if len(id) > 253 || !meshProbeIdentity.MatchString(id) || seen[id] || id == m.s.cfg.Mesh.ID {
				return errors.New("cyclic transit control path")
			}
			seen[id] = true
		}
	}
	if from.ID != origin.ID && !from.Relay {
		return errors.New("unauthorized transit router")
	}
	if destination.ID == m.s.cfg.Mesh.ID {
		if !from.Relay || from.ID == origin.ID {
			return errors.New("unauthorized transit router")
		}
		return m.s.meshPeerMessage(origin, *inner)
	}
	if !m.s.cfg.Mesh.local().Relay {
		return errors.New("transit requires an authorized relay")
	}
	if len(visited) == 0 && from.ID != origin.ID {
		return errors.New("missing multi-hop control path")
	}
	if inner.Kind != "revoke" && !m.s.cfg.Live.Snapshot().AllowClientToClient {
		return nil
	}
	route, ok := m.route(destination.ID)
	if !ok || !route.link.routing || route.next == from.ID || slices.Contains(visited, route.next) {
		return nil
	}
	if len(visited) > 0 {
		if msg.MeshHopLimit <= 1 || route.hops > 1 && !route.link.multiHop {
			return nil
		}
		msg.MeshVisited = append(append([]string(nil), visited...), m.s.cfg.Mesh.ID)
		msg.MeshHopLimit--
	} else if route.hops != 1 {
		return nil
	}
	return route.link.control(msg)
}

// IPv4 TTL and checksum change only at the transit router. The caller owns dst;
// borrowed transport buffers are never modified while another consumer uses them.
func meshTransitPacket(dst, src []byte) bool {
	if len(src) < 20 || src[8] <= 1 || len(dst) < len(src) {
		return false
	}
	copy(dst, src)
	dst[8]--
	sum := uint32(binary.BigEndian.Uint16(dst[10:12])) + 0x100
	sum = (sum & 0xffff) + (sum >> 16)
	binary.BigEndian.PutUint16(dst[10:12], uint16(sum))
	return true
}

// Kept at the socket boundary so fault tests can cut one directed adjacency
// without mutating production route tables or affecting other node links.
type meshDialFunc func(context.Context, MeshMember, string, *tls.Config, *Stats) (*meshConnection, error)

// Independent cost advertisements can briefly disagree about which
// equal-length path wins. Coalesce small changes on healthy two-hop
// paths. Withdrawals and large impairments bypass it.
// The initial cost of either long link can move from 60 to 120 in
// one update. Wait for the corresponding observation on the other
// side before installing a transient winner. Bound this below the
// handover window. Withdrawal and degraded edges bypass settling.
const (
	meshRelaySettle      = 100 * time.Millisecond
	meshRelaySettleDelta = 90
)

func (m *meshNetwork) settleRelayCostsLocked(table *meshRouteTable, incumbents map[string]meshRoute, now time.Time) {
	if m.routeWake == nil {
		return
	}
	var pending map[string]time.Time
	for id, old := range incumbents {
		best := table.routes[id]
		if best.hops != 2 || best.link == old.link || !best.link.multiHop || best.link.quality.peer.Seq == 0 {
			continue
		}
		// A remote cost alarm can overtake the last aggregate on the
		// still-connected two-hop path. Only a relay with a healthy first
		// hop may finish that batch. Never wait through withdrawal or PTO.
		remoteAlarm := old.cost-old.firstCost == meshMaxCost+meshTransitCost
		if remoteAlarm {
			if !m.s.cfg.Mesh.local().Relay || len(old.observations) != 1 || old.observations[0].State != "connected" || old.link.meshQUIC == nil || old.link.meshQUIC.consecutivePTO.Load() != 0 || old.link.backlogAlarm.Load() || len(old.link.queue) >= meshBacklogThreshold || best.cost >= meshMaxCost {
				continue
			}
		} else if old.cost-best.cost > meshRelaySettleDelta {
			continue
		}
		// Bound the wait per destination even if competing relays alternate.
		due := m.settling[id]
		fresh := due.IsZero()
		if fresh {
			due = now.Add(meshRelaySettle)
		}
		if remoteAlarm {
			// Clamp an existing wait too. Repeated updates cannot slide it.
			if capAt := now.Add(20 * time.Millisecond); due.After(capAt) {
				due = capAt
				if !fresh {
					m.signalRouteWatcher()
				}
			}
		}
		if !now.Before(due) || !old.expires.After(due) || !best.expires.After(due) {
			continue
		}
		if pending == nil {
			pending = make(map[string]time.Time)
		}
		pending[id] = due
		if fresh {
			old.link.prepareSwitch(now)
			m.signalRouteWatcher()
		}
		table.routes[id] = old
	}
	// A direct link can become a three-hop detour through the very
	// neighbor whose last burst is still in flight. Announce the high
	// cost immediately, but let that burst leave on the old session
	// before reversing the forwarding direction. No new timer per link.
	if prior := m.routes.Load(); prior != nil && m.s.cfg.Mesh.local().Relay {
		for id := range m.links {
			old := prior.routes[id]
			if old.hops != 1 {
				continue
			}
			best := table.routes[id]
			if !m.canFinishDirectLocked(id, old, best, table) {
				continue
			}
			due := m.settling[id]
			cost := old.link.quality.edgeCost()
			// An ordinary cost change may reach us before the other edges
			// of a ring. Keep the authenticated direct session for one
			// convergence interval, never pin its previously advertised cost.
			if cost != meshMaxCost {
				if old.link.quality.peer.Seq == 0 || best.link.quality.peer.Seq == 0 || cost-best.cost > meshRelaySettleDelta {
					continue
				}
				old.cost, old.firstCost = cost, cost
				if due.IsZero() {
					due = now.Add(meshRelaySettle)
				}
			} else if old.firstCost != meshMaxCost {
				// A fresh alarm must bypass any pending cost-only wait.
				continue
			} else if due.IsZero() {
				// The detour was learned on this incoming link. Bound the
				// additional wait to a fraction of its RTT and one batch.
				rtt := min(best.link.meshQUIC.rtt.Load(), uint64(80000))
				due = now.Add(16*time.Millisecond + time.Duration(rtt)*time.Microsecond/4)
				old.link.drainLimit = now.Add(140*time.Millisecond + meshDrainRTTExtra(old.link.meshQUIC))
			}
			// Feedback for a lost tail can arrive after the first
			// publication. Recheck on the existing timer, but never
			// let subsequent requests slide the absolute upper bound.
			if deadline := old.link.meshQUIC.burstDeadline.Load(); cost == meshMaxCost && deadline > 0 {
				end := meshEpoch.Add(time.Duration(deadline) + meshDrainRTTExtra(old.link.meshQUIC))
				if end.After(old.link.drainLimit) {
					end = old.link.drainLimit
				}
				if end.After(due) {
					due = end
				}
			}
			if !now.Before(due) || !best.expires.After(due) {
				continue
			}
			if pending == nil {
				pending = make(map[string]time.Time)
			}
			pending[id] = due
			if m.settling[id].IsZero() {
				old.link.prepareSwitch(now)
				m.signalRouteWatcher()
			}
			table.routes[id] = old
		}
	}
	m.settling = pending
}

// Gap feedback includes up to 80 ms of round-trip time. For a
// confirmed multi-frame gap on a long path, budget the missing part of
// one RTT before withdrawing the relay advertisement. This never creates
// a wait without a queued gap or extends the original absolute cap.
func meshDrainRTTExtra(q *meshQUICMetrics) time.Duration {
	rtt := q.rtt.Load()
	if rtt < 150000 || q.acked.Load() <= q.lossACKs.Load() || q.consecutivePTO.Load() != 0 {
		return 0
	}
	return time.Duration(min(rtt-80000, uint64(160000))) * time.Microsecond
}

func (m *meshNetwork) nextRelayChangeLocked() time.Time {
	var first time.Time
	for _, candidate := range m.settling {
		if first.IsZero() || candidate.Before(first) {
			first = candidate
		}
	}
	return first
}

// Fail over immediately on loss of the session, backpressure or PTO.
// Only a currently authorized first hop with a matching two-hop prefix
// can take part. The same check runs on every route publication.
func (m *meshNetwork) canFinishDirectLocked(id string, old, best meshRoute, table *meshRouteTable) bool {
	if best.hops != 3 || len(best.path) != 3 || best.path[2] != id || best.path[0] != best.next ||
		best.link == nil || !best.link.multiHop || !best.link.routing || best.link.meshQUIC == nil {
		return false
	}
	l := old.link
	if l == nil || l != m.links[id] || !l.routing || !l.multiHop || l.conn.Context().Err() != nil {
		return false
	}
	if l.meshQUIC == nil || l.meshQUIC.consecutivePTO.Load() != 0 || l.meshQUIC.acked.Load() == 0 ||
		l.backlogAlarm.Load() || len(l.queue) >= meshBacklogThreshold {
		return false
	}
	first, mid := table.routes[best.next], table.routes[best.path[1]]
	return first.hops == 1 && first.link == best.link && mid.link == best.link && mid.hops == 2 && slices.Equal(mid.path, best.path[:2])
}
