package vpn

import (
	"net"
	"net/netip"
	"testing"
)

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
