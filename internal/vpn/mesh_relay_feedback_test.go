package vpn

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A single C->D datagram can contain traffic both for D and for A via D.
// Re-selecting B for A must not silently lose both destinations.
func TestMeshRelayFeedback(t *testing.T) {
	for _, mode := range []string{"mixed", "dual", "dual-revoke", "dual-withdraw", "dual-changed", "dual-expired", "dual-late", "dual-staggered", "expired", "withdrawn", "replaced", "revoked", "late", "transit", "client", "cancelled", "changed"} {
		t.Run(mode, func(t *testing.T) {
			var nodes []MeshMember
			for i, id := range []string{"a", "b", "c", "d"} {
				ip := netip.AddrFrom4([4]byte{10, 77, byte(i + 1), 1})
				nodes = append(nodes, MeshMember{ID: id, IP: ip, Pool: netip.PrefixFrom(ip, 24).Masked(), Relay: id == "b" || id == "d"})
			}
			dual := len(mode) >= 4 && mode[:4] == "dual"
			nodes[0].Relay = true
			s := &Server{cfg: Config{Network: netip.MustParsePrefix("10.77.0.0/16"), MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.routePaths = [][]string{{id, "a"}}
				l.routesAt = time.Now()
				l.meshServer, l.meshNext = s, id
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.cwnd.Store(65536)
				l.allow = func(p []byte) bool { return s.meshOutboundAllowed(p, id, nil) }
				return l
			}
			b, d := makeLink("b"), makeLink("d")
			m.links["b"], m.links["d"] = b, d
			b.quality.outgoing.Cost = 120
			m.rebuildRoutesLocked()
			group := [][]byte{smallPacket("10.77.3.1", "10.77.4.1"), smallPacket("10.77.3.1", "10.77.1.1")}
			if !d.allow(group[0]) || !d.allow(group[1]) {
				t.Fatal("initial routes")
			}
			if mode == "transit" {
				group[1] = smallPacket("10.77.2.1", "10.77.1.1")
			}
			if mode == "client" {
				group[1] = smallPacket("10.77.3.1", "10.77.1.2")
			}
			h := &meshHistory{requests: make(chan meshGap, 1)}
			d.history = h
			capture := &smallCapture{connection: d.conn}
			d.conn = capture
			var sender meshSmallSender
			if n, err := sender.send(d, group, time.Now()); n != 2 || err != nil {
				t.Fatal(n, err)
			}
			if dual {
				b.routePaths = append(b.routePaths, []string{"b", "a", "d"})
				d.quality.setDegraded(true)
			}
			b.quality.outgoing.Cost = 30
			m.rebuildRoutesLocked()
			if m.drains["a"].link != d || d.allow(group[1]) {
				t.Fatal("expected old path via D")
			}
			if dual && m.retiringDirect["d"].direct != d {
				t.Fatal("expected old direct D session")
			}
			now := time.Now().Add(100 * time.Millisecond)
			switch mode {
			case "dual-staggered":
				retired := m.retiringDirect["d"]
				retired.at = retired.at.Add(time.Millisecond)
				m.retiringDirect["d"] = retired
			case "expired", "dual-expired":
				now = now.Add(meshDrainTTL)
			case "withdrawn", "dual-withdraw":
				d.routePaths = nil
			case "replaced":
				m.links["d"] = makeLink("d")
			case "changed", "dual-changed":
				m.links["b"] = makeLink("b")
			case "revoked", "dual-revoke":
				nodes[3].Relay = false
			case "late", "dual-late":
				h.cache[1].when = now
			case "cancelled":
				d.conn.CloseWithError(0, "test")
			}
			m.rebuildRoutesLocked()
			h.requests <- meshGap{1, 1}
			h.retry(d, now)
			want := 0
			if mode == "mixed" || mode == "dual" {
				want = 1
			}
			if got := len(capture.frames) - 1; got != want {
				t.Fatalf("repairs=%d", got)
			}
			if want == 0 {
				// A cancelled writer exits before checking individual requests.
				if mode != "cancelled" && d.meshQUIC.deniedFeedback.Load() != 1 {
					t.Fatal("missing rejection")
				}
				return
			}
			if !bytes.Equal(capture.frames[0], capture.frames[1]) || d.meshQUIC.relayAdmissions.Load() != 1 {
				t.Fatal("changed sequence or body")
			}
			var rx meshSmallWindow
			for _, i := range []int{1, 0} {
				out, ok := rx.decode(capture.frames[i], 1280, nil, d.meshQUIC)
				if !ok || len(out) != 2*i {
					t.Fatal("duplicate or missing delivery", i, len(out))
				}
			}
		})
	}
}
