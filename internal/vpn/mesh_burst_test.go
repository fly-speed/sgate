package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshBurstRecovery(t *testing.T) {
	c := new(smallCapture)
	h := &meshHistory{requests: make(chan meshGap, 4)}
	m := new(meshQUICMetrics)
	m.cwnd.Store(65536)
	l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
	now := time.Now()
	var s meshSmallSender
	var w meshSmallWindow
	p := smallPacket("10.77.1.1", "10.77.2.1")
	for i := 0; i < 45; i++ {
		p[28] = byte(i)
		_, err := s.send(l, [][]byte{p}, now.Add(time.Duration(i)*9*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		if i >= 3 && i < 40 {
			continue
		}
		group, ok := w.decode(c.frames[i], 1280, nil, m)
		if !ok || len(group) != 1 {
			t.Fatal(i)
		}
		w.feedback(l)
	}
	for len(l.probes) > 0 {
		h.request(<-l.probes)
	}
	for i := 0; i < 45; i++ {
		h.retry(l, now.Add(time.Duration(45+i)*9*time.Millisecond))
	}
	if m.gapRetries.Load() != 37 {
		t.Fatal(m.gapRetries.Load())
	}
	for j, b := range c.frames[45:] {
		group, ok := w.decode(b, 1280, nil, m)
		if !ok || len(group) != 1 || int(group[0][28]) != j+3 {
			t.Fatal(j)
		}
		if g, _ := w.decode(c.frames[j+3], 1280, nil, m); len(g) != 0 {
			t.Fatal("duplicate")
		}
	}
}
func TestMeshBurstBounds(t *testing.T) {
	h := &meshHistory{requests: make(chan meshGap, 4)}
	c := new(smallCapture)
	m := new(meshQUICMetrics)
	m.cwnd.Store(65536)
	l := &overlayLink{conn: c, meshQUIC: m, history: h, allow: func([]byte) bool { return false }}
	now := time.Now()
	var s meshSmallSender
	for i := 0; i < 2; i++ {
		s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now)
	}
	bad := make([]byte, 17)
	binary.BigEndian.PutUint64(bad[1:], 1)
	binary.BigEndian.PutUint64(bad[9:], 65)
	h.request(bad)
	if h.busy() {
		t.Fatal("unbounded request")
	}
	h.requests <- meshGap{1, 1}
	h.retry(l, now)
	l.allow = nil
	h.requests <- meshGap{2, 2}
	h.retry(l, now.Add(2*time.Second))
	if len(c.frames) != 2 {
		t.Fatal("expired or revoked batch retried")
	}
}
func TestMeshBurstPriority(t *testing.T) {
	var s meshSmallSchedule
	now := time.Now()
	p := smallPacket("10.77.1.1", "10.77.2.1")
	if s.urgent(p, now) {
		t.Fatal("ordinary packet")
	}
	s.received(p, now)
	p[14], p[18] = p[18], p[14]
	p[21], p[23] = p[23], p[21]
	if !s.urgent(p, now.Add(time.Millisecond)) || s.urgent(p, now.Add(time.Millisecond)) {
		t.Fatal("reply or rate guard")
	}
	p[1] = 46 << 2
	if !s.urgent(p, now) {
		t.Fatal("EF priority")
	}
	if meshSmallDelay(500, false) >= meshSmallDelay(50000, false) || meshSmallDelay(50000, true) >= meshSmallDelay(50000, false) {
		t.Fatal("adaptive window")
	}
}

func TestMeshBurstRouteChange(t *testing.T) {
	nodes, _, dev := meshFixture(t, 3, false, "quic")
	src := nodes[0]
	old, ok := src.mesh.route(nodes[1].cfg.Mesh.ID)
	if !ok || old.link.reroute == nil {
		t.Fatal("missing old link")
	}
	packet := smallPacket(src.cfg.gateway().String(), nodes[2].cfg.gateway().String())
	if old.link.allow(packet) || !old.link.reroute(packet) {
		t.Fatal("did not transfer stale local packet")
	}
	select {
	case got := <-dev[2].in:
		if string(packet) != string(got) {
			t.Fatal("changed packet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new route did not deliver")
	}
	if old.link.reroute(smallPacket(nodes[1].cfg.gateway().String(), nodes[2].cfg.gateway().String())) || old.link.reroute(smallPacket(src.cfg.gateway().String(), nodes[1].cfg.gateway().String())) {
		t.Fatal("redirected a foreign source or unchanged hop")
	}
}

func TestMeshBurstBusyFlow(t *testing.T) {
	var schedule meshSmallSchedule
	p := smallPacket("10.77.1.1", "10.77.2.1")
	now := time.Now()
	schedule.received(p, now)
	schedule.received(p, now.Add(10*time.Millisecond))
	p[14], p[18] = p[18], p[14]
	p[21], p[23] = p[23], p[21]
	if schedule.urgent(p, now.Add(11*time.Millisecond)) {
		t.Fatal("bulk exchange caused early flush")
	}
	p[1] = 40 << 2
	if !schedule.urgent(p, now.Add(11*time.Millisecond)) {
		t.Fatal("priority mark ignored")
	}
}
