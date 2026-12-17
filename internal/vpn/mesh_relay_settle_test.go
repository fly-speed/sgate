package vpn

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestMeshRelaySettle(t *testing.T) {
	for _, mode := range []string{"cancel", "withdraw", "revoke", "degrade", "expire", "large", "timer"} {
		t.Run(mode, func(t *testing.T) {
			nodes := []MeshMember{{ID: "a"}, {ID: "b", Relay: true}, {ID: "c"}, {ID: "d", Relay: true}}
			s := &Server{cfg: Config{Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}, routeWake: make(chan struct{}, 1)}
			s.mesh = m
			for _, id := range []string{"b", "d"} {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.routePaths = [][]string{{id, "a"}}
				l.routesAt = time.Now()
				l.quality.peer.Seq = 1
				m.links[id] = l
			}
			b, d := m.links["b"], m.links["d"]
			check := func(link *overlayLink) {
				t.Helper()
				m.rebuildRoutesLocked()
				if r, ok := m.route("a"); !ok || r.link != link {
					t.Fatalf("unexpected relay %q", r.next)
				}
			}
			check(b)
			b.quality.outgoing.Cost = 80
			check(b)
			due := m.nextRelayChangeLocked()
			if due.IsZero() || len(m.routeWake) != 1 {
				t.Fatal("missing scheduled check")
			}
			check(b)
			if !due.Equal(m.nextRelayChangeLocked()) {
				t.Fatal("deadline moved")
			}
			switch mode {
			case "cancel":
				d.quality.outgoing.Cost = 80
				check(b)
			case "withdraw":
				b.routePaths = nil
				check(d)
			case "revoke":
				nodes[1].Relay = false
				check(d)
			case "degrade":
				b.quality.setDegraded(true)
				check(d)
			case "expire":
				b.routesAt = time.Now().Add(-meshTopologyTTL)
				check(d)
			case "large":
				b.quality.outgoing.Cost = 180
				check(d)
			case "timer":
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); m.watchTopology(ctx) }()
				defer func() { cancel(); <-done }()
				for stop := time.Now().Add(time.Second); time.Now().Before(stop); {
					if r, ok := m.route("a"); ok && r.link == d {
						return
					}
					time.Sleep(time.Millisecond)
				}
				t.Fatal("stable lower-cost route never selected")
			}
			if len(m.settling) != 0 {
				t.Fatal("stale candidate")
			}
		})
	}
}
