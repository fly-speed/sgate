package vpn

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// The feedback for the last direct batches may arrive after the sender
// has already converged on a detour. Reuse only the original session.
func TestMeshDetourFeedback(t *testing.T) {
	for _, mode := range []string{"repair", "expired", "replaced", "withdrawn", "changed", "client", "transit", "wrong-target", "mixed", "cancelled", "after-switch"} {
		t.Run(mode, func(t *testing.T) {
			nodes := []MeshMember{
				{ID: "a", IP: netip.MustParseAddr("10.77.1.1"), Pool: netip.MustParsePrefix("10.77.1.0/24")},
				{ID: "b", Relay: true, IP: netip.MustParseAddr("10.77.2.1"), Pool: netip.MustParsePrefix("10.77.2.0/24")},
				{ID: "c", IP: netip.MustParseAddr("10.77.3.1"), Pool: netip.MustParsePrefix("10.77.3.0/24")},
			}
			s := &Server{cfg: Config{Network: netip.MustParsePrefix("10.77.0.0/16"), MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "a", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.meshServer, l.meshNext = s, id
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.cwnd.Store(65536)
				l.routesAt = time.Now()
				l.allow = func(p []byte) bool { return s.meshOutboundAllowed(p, id, nil) }
				return l
			}
			b, c := makeLink("b"), makeLink("c")
			b.routePaths = [][]string{{"b", "c"}}
			m.links["b"], m.links["c"] = b, c
			m.rebuildRoutesLocked()
			packet := smallPacket("10.77.1.1", "10.77.3.1")
			if !c.allow(packet) {
				t.Fatal("direct unavailable")
			}
			h := &meshHistory{requests: make(chan meshGap, 1)}
			c.history = h
			capture := &smallCapture{connection: c.conn}
			c.conn = capture
			stream := new(meshRepairTestStream)
			h.reliable = stream
			var sender meshSmallSender
			sent := time.Now()
			group := [][]byte{packet}
			switch mode {
			case "client":
				group[0] = smallPacket("10.77.1.2", "10.77.3.1")
			case "transit":
				group[0] = smallPacket("10.77.2.1", "10.77.3.1")
			case "wrong-target":
				group[0] = smallPacket("10.77.1.1", "10.77.3.2")
			case "mixed":
				group = append(group, smallPacket("10.77.1.1", "10.77.3.2"))
			case "after-switch":
				sent = sent.Add(100 * time.Millisecond)
			}
			if _, err := sender.send(c, group, sent); err != nil {
				t.Fatal(err)
			}
			c.quality.setDegraded(true)
			m.rebuildRoutesLocked()
			if r, ok := m.route("c"); !ok || r.next != "b" || c.allow(packet) {
				t.Fatal("detour not selected")
			}
			now := time.Now().Add(150 * time.Millisecond)
			switch mode {
			case "expired":
				now = now.Add(300 * time.Millisecond)
			case "replaced":
				m.links["c"] = makeLink("c")
				m.links["c"].quality.setDegraded(true)
			case "withdrawn":
				delete(m.links, "c")
			case "changed":
				m.links["b"] = makeLink("b")
				m.links["b"].routePaths = b.routePaths
			case "cancelled":
				c.conn.CloseWithError(0, "test")
			}
			m.rebuildRoutesLocked()
			h.requests <- meshGap{1, 1}
			h.retry(c, now)
			got := len(capture.frames) - 1
			if stream.buf.Len() > 0 {
				got++
			}
			t.Logf("repaired=%d", got)
			if (mode == "repair" && got != 1) || (mode != "repair" && got != 0) {
				t.Fatal("wrong recovery decision")
			}
		})
	}
}
