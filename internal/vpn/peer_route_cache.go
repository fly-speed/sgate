package vpn

import (
	"net/netip"
	"sync/atomic"
	"time"
)

// Per-packet dispatch uses immutable route identities and atomic state. Peer
// discovery, ICE signaling and quality estimation stay on the control path.
type peerRoute struct {
	link        atomic.Pointer[overlayLink]
	lease       atomic.Pointer[time.Time]
	useRelay    atomic.Bool
	tcpPolicy   atomic.Bool
	tcpUseRelay atomic.Bool
	lastUsed    atomic.Int64
}

func (m *peerClient) ensureRouteLocked(ip netip.Addr, p *directPeer) *peerRoute {
	if p.route == nil {
		p.route = &peerRoute{}
		p.route.lastUsed.Store(time.Now().UnixNano())
		m.routes.Store(ip, p.route)
	}
	return p.route
}
func (r *peerRoute) authorized(l *overlayLink) bool {
	deadline := r.lease.Load()
	return deadline != nil && time.Now().Before(*deadline) && r.link.Load() == l
}
