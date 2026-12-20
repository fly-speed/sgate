package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshReplicaWindow(t *testing.T) {
	r := new(meshReplica)
	frame := make([]byte, 93)
	frame[0] = 0x45
	frame[3] = 84
	frame[84] = 0xf1
	take := func(id uint64, want bool) {
		binary.BigEndian.PutUint64(frame[85:], id)
		p, ok := r.decode(frame)
		if ok != want || ok && len(p) != 84 {
			t.Fatal(id, ok, len(p))
		}
	}
	take(0, false)
	take(2, true)
	take(1, true)
	take(2, false)
	take(2049, true)
	take(1, false)
	frame[84] = 0
	take(2050, false)
	frame[84] = 0xf1
	take(2050, true)
}
func TestMeshReplicaBounded(t *testing.T) {
	var r meshReplica
	b := &meshInteractive{queue: make(chan *overlayPacket, 16)}
	r.backup.Store(b)
	now := time.Now()
	for i := range 12 {
		p := new(overlayPacket)
		r.copyPacket(p, now)
		if (i < 8) != (p.copyID != 0) {
			t.Fatal(i)
		}
	}
	p := new(overlayPacket)
	r.copyPacket(p, now.Add(20*time.Millisecond))
	if p.copyID != 9 || len(b.queue) != 9 {
		t.Fatal("credit")
	}
	b.closed = true
	r.copyPacket(new(overlayPacket), now.Add(time.Second))
	if len(b.queue) != 9 {
		t.Fatal("closed backup")
	}
}
func TestMeshAdaptiveQUICDuringBulk(t *testing.T) {
	now := time.Now()
	tr := meshTrend{prev: meshSample{at: now, rtt: 200 * time.Millisecond}}
	tr.history[0] = meshSample{at: now.Add(-12 * time.Second), bytes: 6 << 20, sent: 4000, lost: 200}
	if !tr.deferQUIC(true) || !tr.deferQUIC(false) {
		t.Fatal("migrated busy link")
	}
	tr.history[0].bytes = 8192
	if tr.deferQUIC(true) || !tr.deferQUIC(false) {
		t.Fatal("loss handling")
	}
	tr.history[0].lost = 0
	if tr.deferQUIC(false) {
		t.Fatal("no recovery")
	}
}

// Deliver the second copy first across two real TLS sockets, then replay
// the delayed original. The device must see exactly one IP packet.
func TestMeshReplicaDelayedPrimary(t *testing.T) {
	nodes, _, devices := meshFixture(t, 2, false, "tcp")
	var dial int
	var l, other *overlayLink
	await(t, "TCP primary", func() bool {
		for i, s := range nodes {
			m := s.mesh
			m.mu.Lock()
			link := m.links[nodes[1-i].cfg.Mesh.ID]
			m.mu.Unlock()
			if link == nil || link.replica == nil || link.interactive.Load() == nil {
				return false
			}
			if link.dialEndpoint != "" {
				l = link
				dial = i
			} else {
				other = link
			}
		}
		return l != nil && other != nil
	})
	m := nodes[dial].mesh
	n, _ := m.s.cfg.Mesh.member(nodes[1-dial].cfg.Mesh.ID)
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.dialInteractive(l, n, time.Second, true, false) }()
	await(t, "backup", func() bool { return l.replica.backup.Load() != nil && other.replica.backup.Load() != nil })
	p := ipPacket(nodes[dial].cfg.gateway().String(), nodes[1-dial].cfg.gateway().String(), 84)
	orig := overlayPackets.Get().(*overlayPacket)
	orig.n = copy(orig.data[:], p)
	l.replica.copyPacket(orig, time.Now())
	if orig.copyID == 0 {
		t.Fatal("no copy")
	}
	receivePacket(t, devices[1-dial], p)
	l.interactive.Load().queue <- orig
	select {
	case <-devices[1-dial].in:
		t.Fatal("duplicate delivery")
	case <-time.After(100 * time.Millisecond):
	}
}
