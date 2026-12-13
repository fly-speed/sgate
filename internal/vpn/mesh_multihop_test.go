package vpn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestMeshMultiHopChainAcrossTransports(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			nodes, clients, devices := meshFixtureWithSetup(t, 4, false, func(nodes []*Server) {
				for i, s := range nodes {
					cfg := s.cfg.Mesh
					// A -> B <- C <- D. B trusts C through its grant alone.
					active := []MeshMember{}
					grants := []MeshAccessGrant{}
					for src, dst := range []int{1, -1, 1, 2} {
						if dst < 0 {
							continue
						}
						key := fmt.Sprintf("%064x", src+1)
						if i == src {
							peer := cfg.Members[dst]
							peer.Relay = true
							peer.Key = key
							active = append(active, peer)
						}
						if i == dst {
							grants = append(grants, MeshAccessGrant{ID: cfg.Members[src].ID, IP: "127.0.0.1", Key: key, Relay: src == 2})
						}
					}
					cfg.Members = active
					raw, err := json.Marshal(grants)
					if err != nil {
						t.Fatal(err)
					}
					next, err := cfg.WithAccess(raw)
					if err != nil {
						t.Fatal(err)
					}
					*cfg = *next
					cfg.LocalRelay = i == 1 || i == 2
					if err := cfg.ConfigureAddresses(s.cfg.Network, fmt.Sprintf("10.77.%d.0/24", 16+i), ""); err != nil {
						t.Fatal(err)
					}
				}
			}, wire)
			// Each relay checks the reverse route to the origin. A forward
			// advertisement can arrive before the opposite direction converges.
			await(t, "bidirectional chain convergence", func() bool {
				for i, from := range nodes {
					for j, to := range nodes {
						if i == j {
							continue
						}
						r, ok := from.mesh.route(to.cfg.Mesh.ID)
						if !ok || r.hops != max(i, j)-min(i, j) {
							return false
						}
					}
				}
				return true
			})
			for i, from := range nodes {
				for j, to := range nodes {
					if i == j {
						continue
					}
					distance := i - j
					if distance < 0 {
						distance = -distance
					}
					await(t, "multi-hop convergence", func() bool { r, ok := from.mesh.route(to.cfg.Mesh.ID); return ok && r.hops == distance })
					packet := ipPacket(from.cfg.gateway().String(), to.cfg.gateway().String(), 600)
					want := bytes.Clone(packet)
					for hop := 1; hop < distance; hop++ {
						old := bytes.Clone(want)
						meshTransitPacket(want, old)
					}
					devices[i].out <- packet
					receivePacket(t, devices[j], want)
				}
			}
			// Exhausted inner TTL cannot travel past the first relay.
			before := nodes[2].cfg.Stats.Snapshot().Drops
			expired := ipPacket(nodes[3].cfg.gateway().String(), nodes[0].cfg.gateway().String(), 80)
			expired[8] = 1
			devices[3].out <- expired
			await(t, "multi-hop TTL expired", func() bool { return nodes[2].cfg.Stats.Snapshot().Drops > before })
			// Client payload must traverse the same three edges in both directions.
			ca, _, _ := startClient(t, clients[0])
			cd, _, _ := startClient(t, clients[3])
			await(t, "chain clients connected", func() bool { return len(nodes[0].Clients()) == 1 && len(nodes[3].Clients()) == 1 })
			for _, reverse := range []bool{false, true} {
				from, to := ca, cd
				src, dst := nodes[0].Clients()[0].VPNIP, nodes[3].Clients()[0].VPNIP
				if reverse {
					from, to = cd, ca
					src, dst = dst, src
				}
				packet := ipPacket(src, dst, 400)
				want := bytes.Clone(packet)
				for hop := 0; hop < 2; hop++ {
					old := bytes.Clone(want)
					meshTransitPacket(want, old)
				}
				// DATAGRAM delivery may precede client startup readiness. Warm
				// up with bounded retries; never accept corrupt data or TTL.
				delivered := false
				for attempt := 0; attempt < 15 && !delivered; attempt++ {
					from.out <- packet
					select {
					case got := <-to.in:
						if !bytes.Equal(got, want) {
							t.Fatal("corrupt multi-hop client packet")
						}
						delivered = true
					case <-time.After(100 * time.Millisecond):
					}
				}
				if !delivered {
					t.Fatal("multi-hop client payload never delivered", reverse, nodes[0].cfg.Stats.Snapshot(), nodes[3].cfg.Stats.Snapshot())
				}
			}
		})
	}
}

func TestMeshMultiHopPathsRejectCyclesWithdrawAndExpire(t *testing.T) {
	s := &Server{cfg: Config{Mesh: &MeshConfig{ID: "a", Members: []MeshMember{{ID: "a", Relay: true}, {ID: "b", Relay: true}, {ID: "c"}, {ID: "d"}}}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
	s.mesh = m
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
	l := newOverlayTransportLink(conn, conn.control, &Stats{})
	l.routing = true
	l.namedRouting = true
	l.multiHop = true
	m.links["b"] = l
	for _, paths := range [][][]string{{{"c", "d"}}, {{"b", "c", "b", "d"}}, {{"b", "c"}, {"b", "d", "c"}}, {{"b", "bad id"}}, {{"b", "c", "d", "e", "f", "g", "h", "i", "j"}}} {
		if m.receivePathRoutes(l, paths) == nil {
			t.Fatal("invalid path accepted", paths)
		}
	}
	if err := m.receivePathRoutes(l, [][]string{{"b", "c", "d"}}); err != nil {
		t.Fatal(err)
	}
	if r, ok := m.route("d"); !ok || r.hops != 3 {
		t.Fatal("missing three-hop route")
	}
	if paths := m.pathsFor(l); len(paths) != 0 {
		t.Fatal("split horizon advertised back to next hop", paths)
	}
	if err := m.receivePathRoutes(l, [][]string{{"b", "a", "d"}}); err != nil {
		t.Fatal("stale reflected path closed link", err)
	}
	if _, ok := m.route("d"); ok {
		t.Fatal("reflected route accepted")
	}
	m.receivePathRoutes(l, [][]string{{"b", "c", "d"}})
	l.routesAt = time.Now().Add(-meshTopologyTTL - time.Second)
	m.rebuildRoutesLocked()
	if _, ok := m.route("d"); ok {
		t.Fatal("expired path retained")
	}
	m.receivePathRoutes(l, [][]string{{"b", "c", "d"}})
	m.receivePathRoutes(l, nil)
	if _, ok := m.route("d"); ok {
		t.Fatal("withdrawn path retained")
	}
}

func TestMeshMultiHopControlRejectsRevisitAndExhaustedBudget(t *testing.T) {
	cfg := &MeshConfig{ID: "b", Members: []MeshMember{
		{ID: "a", IP: netip.MustParseAddr("10.77.1.1"), Pool: netip.MustParsePrefix("10.77.1.0/24")},
		{ID: "b", IP: netip.MustParseAddr("10.77.2.1"), Pool: netip.MustParsePrefix("10.77.2.0/24"), Relay: true},
		{ID: "c", IP: netip.MustParseAddr("10.77.3.1"), Pool: netip.MustParsePrefix("10.77.3.0/24"), Relay: true},
		{ID: "d", IP: netip.MustParseAddr("10.77.4.1"), Pool: netip.MustParsePrefix("10.77.4.0/24")},
	}}
	s := &Server{cfg: Config{Mesh: cfg}}
	m := &meshNetwork{s: s}
	s.mesh = m
	from := cfg.Members[2]
	base := peerMessage{Kind: "mesh-forward", MeshOrigin: "a", MeshDestination: "d", MeshForward: &peerMessage{Kind: "revoke", Peer: peerDescriptor{IP: cfg.Members[0].IP}}}
	for _, tc := range []struct {
		visited []string
		budget  int
	}{
		{[]string{"a", "b", "c"}, 6}, {[]string{"a", "c", "a", "c"}, 5}, {[]string{"a", "c"}, 0}, {[]string{"a", "c"}, 8}, {[]string{"a", "b"}, 7},
	} {
		msg := base
		msg.MeshVisited = tc.visited
		msg.MeshHopLimit = tc.budget
		if m.forwardControl(from, msg) == nil {
			t.Fatal("invalid control path accepted", tc)
		}
	}
}

func TestMeshMultiHopControlTraversesTwoRelays(t *testing.T) {
	members := []MeshMember{
		{ID: "a", IP: netip.MustParseAddr("10.77.1.1"), Pool: netip.MustParsePrefix("10.77.1.0/24")},
		{ID: "b", IP: netip.MustParseAddr("10.77.2.1"), Pool: netip.MustParsePrefix("10.77.2.0/24"), Relay: true},
		{ID: "c", IP: netip.MustParseAddr("10.77.3.1"), Pool: netip.MustParsePrefix("10.77.3.0/24"), Relay: true},
		{ID: "d", IP: netip.MustParseAddr("10.77.4.1"), Pool: netip.MustParsePrefix("10.77.4.0/24")},
	}
	network := func(id string, next string, hops int) (*meshNetwork, *overlayLink) {
		s := &Server{cfg: Config{Mesh: &MeshConfig{ID: id, Members: members}}}
		m := &meshNetwork{s: s}
		s.mesh = m
		a, b := net.Pipe()
		conn := newRecordConnection(a)
		t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
		l := newOverlayTransportLink(conn, conn.control, &Stats{})
		l.multiHop = true
		l.routing = true
		m.routes.Store(&meshRouteTable{routes: map[string]meshRoute{"a": {link: l, next: next, hops: hops}}})
		return m, l
	}
	c, cb := network("c", "b", 2)
	b, ba := network("b", "a", 1)
	a, _ := network("a", "", 0)
	msg := peerMessage{Kind: "mesh-forward", MeshOrigin: "d", MeshDestination: "a", MeshVisited: []string{"d"}, MeshHopLimit: meshMaxHops, MeshForward: &peerMessage{Kind: "revoke", Peer: peerDescriptor{IP: members[3].IP}}}
	if err := c.forwardControl(members[3], msg); err != nil {
		t.Fatal(err)
	}
	msg = <-cb.controls
	if msg.MeshHopLimit != 7 || len(msg.MeshVisited) != 2 {
		t.Fatal("first relay failed to consume budget")
	}
	if err := b.forwardControl(members[2], msg); err != nil {
		t.Fatal(err)
	}
	msg = <-ba.controls
	if msg.MeshHopLimit != 6 || len(msg.MeshVisited) != 3 {
		t.Fatal("second relay failed to consume budget")
	}
	if err := a.forwardControl(members[1], msg); err != nil {
		t.Fatal("destination rejected valid multi-hop control", err)
	}
}

func TestMeshMultiHopP2PSignaling(t *testing.T) {
	nodes, configs, _ := meshFixtureWithSetup(t, 4, true, func(nodes []*Server) {
		for i, s := range nodes {
			cfg := s.cfg.Mesh
			var keep []MeshMember
			for j, n := range cfg.Members {
				if j == i || j == i-1 || j == i+1 {
					n.Relay = j == 1 || j == 2
					keep = append(keep, n)
				}
			}
			cfg.Members = keep
			cfg.LocalRelay = i == 1 || i == 2
			if err := cfg.ConfigureAddresses(s.cfg.Network, fmt.Sprintf("10.77.%d.0/24", 16+i), ""); err != nil {
				t.Fatal(err)
			}
		}
	}, "quic")
	a, _, _ := startClient(t, configs[0])
	d, _, _ := startClient(t, configs[3])
	await(t, "multi-hop P2P clients", func() bool { return len(nodes[0].Clients()) == 1 && len(nodes[3].Clients()) == 1 })
	packet := ipPacket(nodes[0].Clients()[0].VPNIP, nodes[3].Clients()[0].VPNIP, 200)
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) && configs[0].Stats.Snapshot().DirectActive == 0 {
		a.out <- packet
		select {
		case <-d.in:
		case <-time.After(100 * time.Millisecond):
		}
	}
	await(t, "P2P negotiation across two relays", func() bool {
		return configs[0].Stats.Snapshot().DirectActive == 1 && configs[3].Stats.Snapshot().DirectActive == 1
	})
	// Drain warm-up traffic, then confirm selected P2P bypasses both routers.
	for {
		select {
		case <-d.in:
			continue
		default:
			goto drained
		}
	}
drained:
	a.out <- packet
	receivePacket(t, d, packet)
}

func TestMeshPathHopMetadataDoesNotAffectRouting(t *testing.T) {
	s := &Server{cfg: Config{Mesh: &MeshConfig{ID: "a", Members: []MeshMember{{ID: "a"}, {ID: "b", Relay: true}, {ID: "c"}, {ID: "d"}}}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
	s.mesh = m
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
	l := newOverlayTransportLink(conn, conn.control, &Stats{})
	l.routing = true
	l.namedRouting = true
	l.multiHop = true
	l.wire = "tcp"
	m.links["b"] = l
	paths := [][]string{{"b", "c", "d"}}
	details := [][]meshHopState{{{Transport: "quic", State: "connected", AgeMS: 50}, {Transport: "wss", State: "connected", AgeMS: 100}}}
	if err := m.receivePathRouteDetails(l, paths, details); err != nil {
		t.Fatal(err)
	}
	for _, n := range s.MeshNodes() {
		if n.ID == "d" {
			if fmt.Sprint(n.Path) != "[a b c d]" || len(n.PathLinks) != 3 || n.PathLinks[0].Transport != "tcp" || n.PathLinks[1].Transport != "quic" || n.PathLinks[2].Transport != "wss" || n.PathLinks[2].Source != "peer" {
				t.Fatal("wrong per-hop snapshot", n)
			}
		}
	}
	r, _ := m.route("d")
	stale := r.hopStates(time.Now().Add(meshTopologyTTL))
	if stale[0].State != "connected" || stale[1].State != "stale" {
		t.Fatal("remote freshness not applied", stale)
	}
	details[0][0].Transport = "invented"
	if err := m.receivePathRouteDetails(l, paths, details); err != nil {
		t.Fatal("bad display metadata disconnected route", err)
	}
	r, ok := m.route("d")
	if !ok || r.hopStates(time.Now())[1].State != "unknown" {
		t.Fatal("bad metadata invented protocol or lost route")
	}
	if err := m.receivePathRoutes(l, paths); err != nil {
		t.Fatal(err)
	}
	r, _ = m.route("d")
	if r.hopStates(time.Now())[2].Transport != "" {
		t.Fatal("old peer protocol was guessed")
	}
}
