package vpn

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestMeshRelaySettle(t *testing.T) {
	for _, mode := range []string{"cancel", "offset", "withdraw", "revoke", "degrade", "expire", "large", "timer", "remote", "remote-pto", "remote-withdraw", "remote-revoke", "remote-stale", "remote-backlog"} {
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
			if mode == "offset" {
				// The first measurement on two long links replaces
				// the initial 60 cost. Their updates are staggered.
				b.quality.outgoing.Cost = 120
			}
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
			case "offset":
				d.quality.outgoing.Cost = 120
				check(b)
				if len(m.drains) != 0 {
					t.Fatal("created a spurious handover")
				}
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
			case "remote", "remote-pto", "remote-withdraw", "remote-revoke", "remote-stale", "remote-backlog":
				nodes[2].Relay = true
				b.meshQUIC = new(meshQUICMetrics)
				b.routeDetails = [][]meshHopState{{{State: "connected", Cost: meshMaxCost}}}
				check(b)
				clipped := m.nextRelayChangeLocked()
				if clipped.IsZero() || clipped.After(time.Now().Add(20*time.Millisecond)) || !clipped.Before(due) {
					t.Fatal("alarm did not cap old wait")
				}
				check(b)
				if m.nextRelayChangeLocked() != clipped {
					t.Fatal("extended alarm")
				}
				switch mode {
				case "remote":
					m.settling["a"] = time.Now().Add(-time.Millisecond)
				case "remote-pto":
					b.meshQUIC.consecutivePTO.Store(1)
				case "remote-withdraw":
					b.routePaths = nil
				case "remote-revoke":
					nodes[1].Relay = false
				case "remote-stale":
					b.routeDetails[0][0].State = "stale"
				case "remote-backlog":
					b.backlogAlarm.Store(true)
				}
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

func TestMeshDirectDrainBeforeDetour(t *testing.T) {
	for _, mode := range []string{"deadline", "burst", "pto", "no-ack", "revoke", "withdraw", "closed", "replaced", "backlog", "recover", "unrelated", "not-relay", "peer"} {
		t.Run(mode, func(t *testing.T) {
			members := []MeshMember{{ID: "a"}, {ID: "b", Relay: true}, {ID: "c", Relay: true}, {ID: "d", Relay: true}}
			s := &Server{cfg: Config{Stats: &Stats{}, Mesh: &MeshConfig{ID: "b", Members: members}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}, routeWake: make(chan struct{}, 1)}
			s.mesh = m
			link := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.acked.Store(1)
				l.meshQUIC.rtt.Store(76000)
				l.routesAt = time.Now()
				m.links[id] = l
				return l
			}
			a, c := link("a"), link("c")
			budget := 35 * time.Millisecond
			if mode == "peer" {
				a.quality.peer.Degraded = true
			} else {
				a.quality.setDegraded(true)
			}
			c.routePaths = [][]string{{"c", "d"}}
			m.rebuildRoutesLocked()
			c.routePaths = append(c.routePaths, []string{"c", "d", "a"})
			start := time.Now()
			m.rebuildRoutesLocked()
			due := m.nextRelayChangeLocked()
			if due.Before(start.Add(budget)) || due.After(time.Now().Add(budget)) || len(m.routeWake) != 1 {
				t.Fatal("missing bounded transition", due)
			}
			if r, ok := m.route("a"); !ok || r.link != a || r.cost != meshMaxCost {
				t.Fatal("old direct cost must remain degraded")
			}
			m.rebuildRoutesLocked()
			if !m.nextRelayChangeLocked().Equal(due) {
				t.Fatal("extended deadline")
			}
			want := c
			// Feedback may first arrive after the detour timer was armed.
			a.probes = make(chan []byte, 2)
			w := new(meshSmallWindow)
			w.requestGap(a, 213, 224)
			switch mode {
			case "burst":
				m.rebuildRoutesLocked()
				end := m.nextRelayChangeLocked()
				if !end.After(due) || end != a.drainLimit || end.After(time.Now().Add(140*time.Millisecond)) {
					t.Fatal("late feedback not bounded", end, due)
				}
				w.requestGap(a, 225, 244)
				m.rebuildRoutesLocked()
				if !m.nextRelayChangeLocked().Equal(end) {
					t.Fatal("repeat feedback extended window")
				}
				a.drainLimit = time.Now().Add(-time.Millisecond)
				m.settling["a"] = a.drainLimit
			case "deadline", "peer":
				a.meshQUIC.burstDeadline.Store(0)
				m.settling["a"] = time.Now().Add(-time.Millisecond)
			case "pto":
				a.meshQUIC.consecutivePTO.Store(1)
			case "no-ack":
				a.meshQUIC.acked.Store(0)
			case "backlog":
				a.backlogAlarm.Store(true)
			case "revoke":
				members[2].Relay = false
				want = a
			case "not-relay":
				members[1].Relay = false
			case "withdraw":
				c.routePaths = c.routePaths[:1]
				want = a
			case "recover":
				a.quality.setDegraded(false)
				want = a
			case "closed":
				a.conn.CloseWithError(0, "closed")
			case "replaced":
				link("a").quality.setDegraded(true)
			case "unrelated":
				c.routePaths = c.routePaths[1:]
			}
			m.rebuildRoutesLocked()
			if r, ok := m.route("a"); !ok || r.link != want || len(m.settling) != 0 {
				t.Fatalf("unexpected path %v, deadline %v", r.path, m.settling)
			}
		})
	}
}

func TestMeshDirectCostSettle(t *testing.T) {
	// Keep the direct edge 30 above a three-hop route, including both relays.
	const directPrice = 3*meshDefaultCost + 2*meshTransitCost + 30
	for _, mode := range []string{"recover", "deadline", "alarm", "pto", "backlog", "large", "revoke", "withdraw", "replace", "closed"} {
		t.Run(mode, func(t *testing.T) {
			members := []MeshMember{{ID: "a"}, {ID: "b", Relay: true}, {ID: "c", Relay: true}, {ID: "d", Relay: true}}
			s := &Server{cfg: Config{Stats: &Stats{}, Mesh: &MeshConfig{ID: "b", Members: members}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}, routeWake: make(chan struct{}, 1)}
			s.mesh = m
			link := func(id string) *overlayLink {
				a, b := net.Pipe()
				conn := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
				l := newOverlayTransportLink(conn, conn.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.acked.Store(20)
				l.quality.peer.Seq = 1
				l.routesAt = time.Now()
				m.links[id] = l
				return l
			}
			a, c := link("a"), link("c")
			c.routePaths = [][]string{{"c", "d"}, {"c", "d", "a"}}
			m.rebuildRoutesLocked()
			a.quality.outgoing.Cost = directPrice - 2*meshTransitCost
			m.rebuildRoutesLocked()
			if r, ok := m.route("a"); !ok || r.link != a || !m.nextRelayChangeLocked().IsZero() {
				t.Fatal("ignored relay costs")
			}
			a.quality.outgoing.Cost = directPrice
			start := time.Now()
			m.rebuildRoutesLocked()
			due := m.nextRelayChangeLocked()
			if due.Before(start.Add(meshRelaySettle)) || due.After(time.Now().Add(meshRelaySettle)) || len(m.routeWake) != 1 {
				t.Fatal("deadline", due)
			}
			if r, ok := m.route("a"); !ok || r.link != a || r.cost != directPrice || r.firstCost != directPrice {
				t.Fatal("incorrect incumbent", r)
			}
			m.rebuildRoutesLocked()
			if m.nextRelayChangeLocked() != due {
				t.Fatal("deadline slid")
			}
			want := c
			switch mode {
			case "recover":
				a.quality.outgoing.Cost = 100
				want = a
			case "deadline":
				m.settling["a"] = start
			case "alarm":
				a.quality.setDegraded(true)
			case "pto":
				a.meshQUIC.consecutivePTO.Store(1)
			case "backlog":
				a.backlogAlarm.Store(true)
			case "large":
				a.quality.outgoing.Cost = directPrice + 90
			case "revoke":
				members[2].Relay = false
				want = a
			case "withdraw":
				c.routePaths = c.routePaths[:1]
				want = a
			case "replace":
				link("a").quality.outgoing.Cost = directPrice
			case "closed":
				a.conn.CloseWithError(0, "test")
			}
			m.rebuildRoutesLocked()
			if r, ok := m.route("a"); !ok || r.link != want || len(m.settling) != 0 {
				t.Fatalf("unexpected %v, timer %v", r.path, m.settling)
			}
		})
	}
}

func TestMeshDirectDrainRTT(t *testing.T) {
	var m meshQUICMetrics
	m.acked.Store(2)
	for _, tc := range []struct {
		rtt   uint64
		extra time.Duration
	}{{76000, 0}, {149999, 0}, {224000, 144}, {400000, 160}} {
		m.rtt.Store(tc.rtt)
		if meshDrainRTTExtra(&m) != tc.extra*time.Millisecond {
			t.Fatal(tc)
		}
	}
	m.lossACKs.Store(2)
	if meshDrainRTTExtra(&m) != 0 {
		t.Fatal("no ACK progress")
	}
	m.acked.Store(3)
	m.consecutivePTO.Store(1)
	if meshDrainRTTExtra(&m) != 0 {
		t.Fatal("no delay during PTO")
	}
}
