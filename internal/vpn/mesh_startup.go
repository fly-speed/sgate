package vpn

import (
	"bytes"
	"net/netip"
	"sync"
	"time"
)

// Only local TUN traffic to a known node may wait for route publication.
// No client traffic, transit packets, TCP data or alternate-path injection.
type meshStartupQueue struct {
	sync.Mutex
	entries []meshStartPacket
}
type meshStartPacket struct {
	id      string
	dst     netip.Addr
	expires time.Time
	packet  []byte
}

func meshStartRequest(p []byte, src, dst netip.Addr) bool {
	a, b, ok := ipv4(p, 128)
	if !ok || a != src || b != dst || p[6]&0x3f != 0 || p[7] != 0 {
		return false
	}
	h := int(p[0]&15) * 4
	switch p[9] {
	case 1:
		return len(p) >= h+8 && p[h] == 8 && p[h+1] == 0
	case 6:
		return len(p) >= h+20 && p[h+13]&0x3f == 2 && h+int(p[h+12]>>4)*4 == len(p)
	}
	return false
}

func (m *meshNetwork) holdStart(n MeshMember, dst netip.Addr, p []byte) bool {
	if dst != n.IP || !meshStartRequest(p, m.s.cfg.gateway(), dst) {
		return false
	}
	q := &m.startup
	q.Lock()
	defer q.Unlock()
	if len(q.entries) >= 16 {
		return false
	}
	q.entries = append(q.entries, meshStartPacket{n.ID, dst, time.Now().Add(1800 * time.Millisecond), bytes.Clone(p)})
	m.signalRouteWatcher()
	return true
}

func (m *meshNetwork) drainStart(now time.Time) time.Time {
	q := &m.startup
	q.Lock()
	defer q.Unlock()
	keep := q.entries[:0]
	for _, e := range q.entries {
		owner, known := m.s.cfg.Mesh.owner(e.dst)
		if !now.Before(e.expires) || !known || owner.ID != e.id || owner.IP != e.dst {
			m.s.cfg.Stats.drops.Add(1)
			continue
		}
		r, ok := m.route(e.id)
		if !ok {
			keep = append(keep, e)
			continue
		}
		if !r.link.send(e.packet) {
			m.s.cfg.Stats.drops.Add(1)
		}
	}
	clear(q.entries[len(keep):])
	q.entries = keep
	if len(keep) > 0 {
		return keep[0].expires
	}
	return time.Time{}
}
