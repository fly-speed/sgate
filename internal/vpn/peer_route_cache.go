package vpn

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Per-packet dispatch uses immutable route identities and atomic state. Peer
// discovery, ICE signaling and quality estimation stay on the control path.
type peerRoute struct {
	synMu       sync.Mutex
	syns        [16]handshakeAttempt
	nextSyn     int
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

// Remember only handshake packets actually offered to the direct path. If the
// kernel retries a SYN (or SYN-ACK), let the VPN relay carry that retry even
// while the old ICE lease is still valid. Never inject duplicate TCP packets.
type handshakeAttempt struct {
	ports, seq uint32
	at         time.Time
}

func (r *peerRoute) retryHandshake(packet []byte, now time.Time) bool {
	if len(packet) < 40 || packet[9] != 6 {
		return false
	}
	h := int(packet[0]&15) * 4
	if h < 20 || len(packet) < h+20 || packet[h+13]&2 == 0 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return false
	}
	ports, seq := binary.BigEndian.Uint32(packet[h:]), binary.BigEndian.Uint32(packet[h+4:])
	r.synMu.Lock()
	defer r.synMu.Unlock()
	for _, a := range r.syns {
		if a.ports == ports && a.seq == seq && now.Sub(a.at) < 30*time.Second {
			return true
		}
	}
	r.syns[r.nextSyn] = handshakeAttempt{ports, seq, now}
	r.nextSyn = (r.nextSyn + 1) % len(r.syns)
	return false
}
