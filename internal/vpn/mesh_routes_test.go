package vpn

import (
	"flag"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMeshInitialSetupWithoutPeerFiles(t *testing.T) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	RegisterFlags(fs, "server")
	base := "../../samples/mesh-default"
	for key, value := range map[string]string{
		"vpn-network": "10.77.0.0/16", "vpn-mesh-enabled": "true", "vpn-mesh-node-id": "server-c",
		"vpn-mesh-network": "10.77.3.0/24", "vpn-mesh-ip": "10.77.3.1",
		"vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-c.pem"), "vpn-mesh-key": filepath.Join(base, "server-c.key"),
	} {
		if err := fs.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	m, err := MeshFromSettings(fs)
	if err != nil {
		t.Fatal("local setup must not require peer files", err)
	}
	if len(m.Members) != 1 || m.Members[0].ID != "server-c" || m.local().IP.String() != "10.77.3.1" || len(m.access.grants) != 0 {
		t.Fatal("unexpected initial membership or grants")
	}
	if _, err := m.accessGrant("server-a", &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345}); err == nil {
		t.Fatal("uninitialized access grants authorized a peer")
	}
	grantPath := filepath.Join(t.TempDir(), "grants.json")
	if err := os.WriteFile(grantPath, []byte(`[{"id":"server-a","ip":"192.0.2.1","key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	fs.Set("vpn-mesh-access-file", grantPath)
	granted, err := MeshFromSettings(fs)
	if err != nil || len(granted.Members) != 2 {
		t.Fatal("receiver requires only a grant, not a separate member file", err)
	}
	peer, ok := granted.member("server-a")
	if !ok || len(peer.Endpoints) != 0 || peer.Key != "" || peer.Relay || fs.Lookup("vpn-mesh-members-file").Value.String() != "" {
		t.Fatal("implicit peer gained dialing/relay/key privileges or changed saved fields")
	}
	fs.Set("vpn-mesh-access-file", "")
	m.Listen = "127.0.0.1:0"
	s, _, _ := fixtureWire(t, 4, NoiseConfig{}, "quic", func(c *Config) {
		c.Network = netip.MustParsePrefix("10.77.0.0/16")
		c.Mesh = m
	})
	if len(s.MeshNodes()) != 1 || s.cfg.gateway().String() != "10.77.3.1" {
		t.Fatal("standalone mesh node did not start with its configured VPN IP")
	}
	for _, field := range []string{"vpn-mesh-members-file", "vpn-mesh-access-file"} {
		fs.Set(field, filepath.Join(t.TempDir(), "missing.json"))
		if _, err := MeshFromSettings(fs); err == nil {
			t.Fatal("explicit missing file accepted", field)
		}
		fs.Set(field, "")
	}
	fs.Set("vpn-mesh-network", "")
	fs.Set("vpn-mesh-ip", "")
	if _, err := MeshFromSettings(fs); err == nil {
		t.Fatal("local subnet must still be configured")
	}
}

func TestMeshTransitRejectsUntrustedRouterAndNestedControl(t *testing.T) {
	nodes := []MeshMember{
		{ID: "a", IP: netip.MustParseAddr("10.77.0.1"), Pool: netip.MustParsePrefix("10.77.16.0/24")},
		{ID: "b", IP: netip.MustParseAddr("10.77.0.2"), Pool: netip.MustParsePrefix("10.77.17.0/24")},
		{ID: "c", IP: netip.MustParseAddr("10.77.0.3"), Pool: netip.MustParsePrefix("10.77.18.0/24")},
	}
	s := &Server{cfg: Config{MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "b", Members: nodes}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
	s.mesh = m
	p := ipPacket(nodes[0].IP.String(), nodes[1].IP.String(), 80)
	// A directly authenticated ordinary C cannot originate A's source address.
	s.receiveMesh(nodes[2], p)
	if s.cfg.Stats.Snapshot().Drops != 1 {
		t.Fatal("ordinary member impersonated another member")
	}
	trusted := nodes[2]
	trusted.Relay = true
	// Even configured trust cannot bypass routing-capability negotiation.
	s.receiveMesh(trusted, p)
	if s.cfg.Stats.Snapshot().Drops != 2 {
		t.Fatal("unnegotiated relay accepted")
	}
	msg := peerMessage{Kind: "mesh-forward", MeshOrigin: "a", MeshDestination: "b", MeshForward: &peerMessage{Kind: "revoke", Peer: peerDescriptor{IP: nodes[0].IP}}}
	if m.forwardControl(nodes[2], msg) == nil {
		t.Fatal("ordinary member forwarded another member's revocation")
	}
	msg.MeshForward.MeshForward = &peerMessage{Kind: "revoke"}
	if m.forwardControl(trusted, msg) == nil {
		t.Fatal("recursive relay envelope accepted")
	}
}

func TestMeshTopologyDoesNotOfferUnnegotiatedTransit(t *testing.T) {
	s := &Server{cfg: Config{Mesh: &MeshConfig{ID: "c", Members: []MeshMember{{ID: "b"}, {ID: "c", Relay: true}, {ID: "a"}}}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
	s.mesh = m
	for _, id := range []string{"a", "b"} {
		a, b := net.Pipe()
		c := newRecordConnection(a)
		t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
		l := newOverlayTransportLink(c, c.control, &Stats{})
		l.routing = id == "a"
		m.links[id] = l
	}
	m.publishTopology()
	msg := <-m.links["a"].controls
	if msg.Kind != "mesh-topology" || msg.MeshNeighbors != 1 {
		t.Fatal("legacy or mismatched neighbor advertised for transit", msg.MeshNeighbors)
	}
	if r, ok := m.route("b"); !ok || r.hops != 1 {
		t.Fatal("direct legacy connectivity was lost")
	}
}

func TestMeshDirectAddressRefreshDoesNotRequireRoutingNegotiation(t *testing.T) {
	nodes, _, _ := meshFixtureWithSetup(t, 2, false, dynamicMeshSetup(t, false), "quic")
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
	l := newOverlayTransportLink(conn, conn.control, &Stats{})
	nodes[0].mesh.publishAddresses([]*overlayLink{l})
	select {
	case msg := <-l.controls:
		if msg.Kind != "mesh-address" || msg.MeshAddress == nil || msg.MeshAddress.ID != nodes[0].cfg.Mesh.ID {
			t.Fatal("direct address refresh missing")
		}
	default:
		t.Fatal("legacy membership mismatch suppressed local address refresh")
	}
}

func TestNamedMeshTopologyRejectsInvalidAndExpiresRoutes(t *testing.T) {
	s := &Server{cfg: Config{Mesh: &MeshConfig{ID: "a", Members: []MeshMember{{ID: "a"}, {ID: "b", Relay: true}, {ID: "c"}}}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
	s.mesh = m
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
	l := newOverlayTransportLink(conn, conn.control, &Stats{})
	l.routing, l.namedRouting = true, true
	m.links["b"] = l
	for _, ids := range [][]string{{"c", "c"}, {"Bad ID"}, make([]string, 64)} {
		if m.receiveNamedTopology(l, ids) == nil {
			t.Fatal("invalid named topology accepted")
		}
	}
	if err := m.receiveNamedTopology(l, []string{"a", "c"}); err != nil {
		t.Fatal(err)
	}
	if r, ok := m.route("c"); !ok || r.hops != 2 || r.next != "b" {
		t.Fatal("missing named route")
	}
	if err := m.receiveNamedTopology(l, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.route("c"); ok {
		t.Fatal("withdrawn neighbor route retained")
	}
	m.receiveNamedTopology(l, []string{"c"})
	l.topologyAt = time.Now().Add(-meshTopologyTTL - time.Second)
	m.rebuildRoutesLocked()
	if _, ok := m.route("c"); ok {
		t.Fatal("expired named route retained")
	}
}

func TestMeshSnapshotLocalTopologyAndExpiry(t *testing.T) {
	members := []MeshMember{{ID: "b", Endpoints: []string{"quic://b:443"}}, {ID: "c", Relay: true, Endpoints: []string{"quic://c:443"}}, {ID: "a", Endpoints: []string{"quic://a:443"}}}
	s := &Server{cfg: Config{Mesh: &MeshConfig{ID: "a", Members: members}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
	s.mesh = m
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
	link := newOverlayTransportLink(conn, conn.control, &Stats{})
	link.routing, link.topology, link.topologyAt = true, 3, time.Now() // Sorted IDs a,b,c: C advertises A and B.
	m.links["c"] = link
	m.rebuildRoutesLocked()
	find := func(id string) MeshSnapshot {
		t.Helper()
		for _, n := range s.MeshNodes() {
			if n.ID == id {
				return n
			}
		}
		t.Fatalf("missing node %s", id)
		return MeshSnapshot{}
	}
	if n := find("a"); !n.Self || !n.Online || !n.TopologyKnown || len(n.Neighbors) != 1 || n.Neighbors[0] != "c" {
		t.Fatalf("local snapshot: %+v", n)
	}
	if n := find("b"); !n.Online || n.Hops != 2 || n.NextHop != "c" || n.TopologyKnown {
		t.Fatalf("relay snapshot: %+v", n)
	}
	if n := find("c"); !n.Relay || !n.Online || n.Hops != 1 || !n.TopologyKnown || len(n.Neighbors) != 2 || n.Neighbors[0] != "a" || n.Neighbors[1] != "b" {
		t.Fatalf("neighbor snapshot: %+v", n)
	}
	link.topologyAt = time.Now().Add(-meshTopologyTTL - time.Second)
	if n := find("c"); !n.Online || n.TopologyKnown || len(n.Neighbors) != 0 {
		t.Fatalf("expired direct snapshot: %+v", n)
	}
	if n := find("b"); n.Online || n.Hops != 0 {
		t.Fatalf("expired relay snapshot: %+v", n)
	}
	conn.CloseWithError(0, "test")
	if n := find("c"); n.Online {
		t.Fatalf("closed link snapshot: %+v", n)
	}
	if n := find("a"); len(n.Neighbors) != 0 {
		t.Fatalf("closed local neighbor: %+v", n)
	}
}

func TestBundledMeshCertificatesUseDistinctIdentities(t *testing.T) {
	dir := t.TempDir()
	members := filepath.Join(dir, "members.json")
	content := "[]"
	if err := os.WriteFile(members, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	base := "../../samples/mesh-default"
	for _, id := range []string{"server-a", "server-b", "server-c"} {
		m, err := LoadMesh(id, "127.0.0.1:8447", members, filepath.Join(base, "mesh-ca.pem"), filepath.Join(base, id+".pem"), filepath.Join(base, id+".key"), false)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.ConfigureAddresses(netip.MustParsePrefix("10.77.0.0/16"), "10.77.1.0/24", ""); err != nil {
			t.Fatal(err)
		}
		if err = m.validate(netip.MustParsePrefix("10.77.0.0/16")); err != nil {
			t.Fatal(id, err)
		}
		m.ID = "other-node"
		if m.validate(netip.MustParsePrefix("10.77.0.0/16")) == nil {
			t.Fatal("certificate identity bypass")
		}
	}
}

func TestMeshEmptyMemberFileCanApplyAndStart(t *testing.T) {
	for _, raw := range []string{"null", "{}", "[] []"} {
		if _, err := DecodeMeshMembers([]byte(raw)); err == nil {
			t.Fatalf("invalid member file accepted: %s", raw)
		}
	}
	members, err := DecodeMeshMembers([]byte("[]"))
	if err != nil || members == nil || len(members) != 0 {
		t.Fatalf("empty JSON array rejected: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "members.json")
	if err = os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	RegisterFlags(fs, "server")
	for key, value := range map[string]string{
		"vpn-network": "10.77.0.0/16", "vpn-mesh-enabled": "true", "vpn-mesh-node-id": "server-c",
		"vpn-mesh-network": "10.77.3.0/24", "vpn-mesh-ip": "10.77.3.1", "vpn-mesh-members-file": path,
		"vpn-mesh-ca": "../../samples/mesh-default/mesh-ca.pem", "vpn-mesh-cert": "../../samples/mesh-default/server-c.pem", "vpn-mesh-key": "../../samples/mesh-default/server-c.key",
	} {
		if err = fs.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	m, err := MeshFromSettings(fs)
	if err != nil {
		t.Fatal("cannot apply empty member file", err)
	}
	if len(m.Members) != 1 || m.Members[0].ID != "server-c" {
		t.Fatal("local member not retained", m.Members)
	}
	m.Listen = "127.0.0.1:0"
	server, _, _ := fixtureWire(t, 4, NoiseConfig{}, "quic", func(c *Config) { c.Network = netip.MustParsePrefix("10.77.0.0/16"); c.Mesh = m })
	if len(server.MeshNodes()) != 1 || server.cfg.gateway().String() != "10.77.3.1" {
		t.Fatal("empty remote membership changed local identity or VPN IP")
	}
}

func TestMeshTransitGatewayHint(t *testing.T) {
	a := MeshMember{ID: "a", IP: netip.MustParseAddr("10.77.0.1"), Pool: netip.MustParsePrefix("10.77.16.0/24")}
	b := MeshMember{ID: "b", IP: netip.MustParseAddr("10.77.0.2"), Pool: netip.MustParsePrefix("10.77.17.0/24")}
	c := MeshMember{ID: "c", Relay: true}
	live, err := NewLiveSettings(LiveConfig{AllowClientToClient: true})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: Config{Live: live, Mesh: &MeshConfig{ID: "b", Members: []MeshMember{a, b, c}}}}
	m := &meshNetwork{s: s}
	client := a.Pool.Addr().Next()
	for _, tc := range []struct {
		kind        string
		hint, relay bool
		src, dst    netip.Addr
		ok          bool
	}{
		{"request", true, true, client, b.IP, true},
		{"request", true, false, client, b.IP, false},
		{"request", false, true, client, b.IP, false},
		{"request", true, true, client, a.IP, false},
		{"request", true, true, b.Pool.Addr().Next(), b.IP, false},
		{"signal", true, true, client, b.IP, false},
		{"grant", true, true, client, b.IP, false},
	} {
		c.Relay = tc.relay
		inner := peerMessage{Kind: tc.kind, Prewarm: tc.hint, Peer: peerDescriptor{IP: tc.src}, To: tc.dst}
		err := m.forwardControl(c, peerMessage{Kind: "mesh-forward", MeshOrigin: a.ID, MeshDestination: b.ID, MeshForward: &inner})
		if (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}
