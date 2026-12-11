package vpn

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"
)

// Transit is deliberately limited to one intermediate node. A relay advertises
// only its live direct neighbors; transit never recursively follows a relay.
// This prevents routing loops even during simultaneous link failures.
type meshRoute struct {
	link *overlayLink
	next string
	hops int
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

// Called with m.mu held; data forwarding reads the immutable table atomically.
func (m *meshNetwork) rebuildRoutesLocked() {
	nodes := m.s.cfg.Mesh.routingMembers()
	table := &meshRouteTable{routes: make(map[string]meshRoute, len(nodes))}
	for id, l := range m.links {
		if l.conn.Context().Err() == nil {
			table.routes[id] = meshRoute{l, id, 1}
		}
	}
	now := time.Now()
	for _, dst := range nodes {
		if dst.ID == m.s.cfg.Mesh.ID {
			continue
		}
		if _, ok := table.routes[dst.ID]; ok {
			continue
		}
		for _, via := range nodes {
			l := m.links[via.ID]
			resolved, _ := m.s.cfg.Mesh.member(via.ID)
			if !resolved.Relay || l == nil || !l.routing || l.conn.Context().Err() != nil || now.Sub(l.topologyAt) > meshTopologyTTL || !m.hasNeighbor(l, dst.ID) {
				continue
			}
			table.routes[dst.ID] = meshRoute{l, via.ID, 2}
			break
		}
	}
	m.routes.Store(table)
}
func (m *meshNetwork) route(id string) (meshRoute, bool) {
	table := m.routes.Load()
	if table == nil {
		return meshRoute{}, false
	}
	r, ok := table.routes[id]
	return r, ok && r.link.conn.Context().Err() == nil
}
func (m *meshNetwork) publishTopology() {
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
		if l.namedRouting {
			_ = l.control(peerMessage{Kind: "mesh-topology-v2", MeshNeighborIDs: ids})
		} else if l.routing {
			_ = l.control(peerMessage{Kind: "mesh-topology", MeshNeighbors: bits})
		}
	}
	m.publishAddresses(links)
}
func (m *meshNetwork) watchTopology(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.publishTopology()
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
func (m *meshNetwork) forwardControl(from MeshMember, msg peerMessage) error {
	inner := msg.MeshForward
	origin, known := m.s.cfg.Mesh.member(msg.MeshOrigin)
	destination, exists := m.s.cfg.Mesh.member(msg.MeshDestination)
	if !known || !exists || inner == nil || inner.MeshForward != nil || origin.ID == destination.ID {
		return errors.New("invalid mesh transit envelope")
	}
	switch inner.Kind {
	case "request", "grant", "signal":
		if !origin.Pool.Contains(inner.Peer.IP) || !destination.Pool.Contains(inner.To) {
			return errors.New("invalid transit source or destination")
		}
	case "revoke":
		if inner.Peer.IP != origin.IP {
			return errors.New("invalid transit revocation")
		}
	default:
		return errors.New("unsupported transit control message")
	}
	if destination.ID == m.s.cfg.Mesh.ID {
		if !from.Relay || from.ID == origin.ID {
			return errors.New("unauthorized transit router")
		}
		return m.s.meshPeerMessage(origin, *inner)
	}
	if !m.s.cfg.Mesh.local().Relay || from.ID != origin.ID {
		return errors.New("transit requires an authorized one-hop origin")
	}
	if inner.Kind != "revoke" && !m.s.cfg.Live.Snapshot().AllowClientToClient {
		return nil
	}
	// Only a direct next hop is allowed here. Never recursively wrap or relay.
	route, ok := m.route(destination.ID)
	if !ok || route.hops != 1 {
		return nil
	}
	if !route.link.routing {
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
