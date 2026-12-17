package vpn

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestMeshHandoverReturnDirect(t *testing.T) {
	for _, mode := range []string{"return", "withdraw", "other-path", "expired", "replaced", "direct-replaced", "revoked", "client"} {
		t.Run(mode, func(t *testing.T) {
			nodes := []MeshMember{
				{ID: "a", IP: netip.MustParseAddr("10.77.0.1"), Pool: netip.MustParsePrefix("10.77.16.0/24")},
				{ID: "b", Relay: true}, {ID: "c", IP: netip.MustParseAddr("10.77.0.3"), Pool: netip.MustParsePrefix("10.77.18.0/24")}, {ID: "d", Relay: true}}
			dev := newMemoryDevice()
			s := &Server{dev: dev, cfg: Config{MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}, routeWake: make(chan struct{}, 1)}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.routePaths = [][]string{{id, "a"}}
				l.routesAt = time.Now()
				return l
			}

			b, a := makeLink("b"), makeLink("a")
			a.routePaths = nil
			b.routePaths = [][]string{{"b", "d", "a"}}
			m.links["b"] = b
			m.links["a"] = a
			a.quality.setDegraded(true)
			m.rebuildRoutesLocked()
			if r, ok := m.route("a"); !ok || r.hops != 3 || r.link != b {
				t.Fatalf("initial route %+v", r)
			}
			a.quality.setDegraded(false)
			m.rebuildRoutesLocked()
			if r, ok := m.route("a"); !ok || r.hops != 1 || r.link != a {
				t.Fatal("direct route not restored")
			}
			src := "10.77.0.1"
			switch mode {
			case "withdraw":
				b.routePaths = nil
			case "other-path":
				b.routePaths = [][]string{{"b", "a"}}
			case "expired":
				b.routesAt = time.Now().Add(-meshTopologyTTL)
			case "replaced":
				m.links["b"] = makeLink("b")
			case "direct-replaced":
				m.links["a"] = makeLink("a")
				m.links["a"].routePaths = nil
				m.rebuildRoutesLocked()
			case "revoked":
				nodes[1].Relay = false
			case "client":
				src = "10.77.16.2"
			}
			p := smallPacket(src, "10.77.0.3")
			for i := 0; i < 17; i++ {
				p[28] = byte(i)
				s.receiveMeshPacket(nodes[1], p, nil, b, true)
			}
			m.drainHandover(time.Now().Add(time.Second))
			t.Logf("mode=%s delivered=%d drained=%d rejected=%d", mode, len(dev.in), s.cfg.Stats.meshDrained.Load(), s.cfg.Stats.meshRejected.Load())
			if mode == "return" {
				if len(dev.in) != 17 || s.cfg.Stats.meshDrained.Load() != 17 {
					t.Fatal("in-flight datagrams lost")
				}
				for i := 0; i < 17; i++ {
					if got := <-dev.in; got[28] != byte(i) {
						t.Fatal("order")
					}
				}
			} else if len(dev.in) != 0 || s.cfg.Stats.meshDrained.Load() != 0 {
				t.Fatal("accepted invalid old route")
			}
		})
	}
}
