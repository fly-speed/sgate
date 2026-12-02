package vpn

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func dynamicMeshSetup(t *testing.T, relay bool) func([]*Server) {
	return func(nodes []*Server) {
		for i, s := range nodes {
			s.cfg.Mesh.LocalRelay = relay && i == 2
			if relay {
				for j := range s.cfg.Mesh.Members {
					if j == 2 {
						s.cfg.Mesh.Members[j].Relay = true
					}
				}
			}
			prefix := fmt.Sprintf("10.77.%d.0/24", 16+i)
			if err := s.cfg.Mesh.ConfigureAddresses(s.cfg.Network, prefix, ""); err != nil {
				t.Fatal(err)
			}
			// Identity/endpoint entries contain no manually configured remote addresses.
			for _, n := range s.cfg.Mesh.Members {
				if n.IP.IsValid() || n.Pool.IsValid() {
					t.Fatal("static remote address leaked")
				}
			}
		}
	}
}
func TestMeshDynamicAddressAdvertisements(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			servers, clients, devs := meshFixtureWithSetup(t, 3, false, dynamicMeshSetup(t, false), wire)
			a, b := servers[0], servers[1]
			await(t, "learned remote subnet", func() bool { n, ok := a.cfg.Mesh.owner(b.cfg.gateway()); return ok && n.ID == b.cfg.Mesh.ID })
			packet := ipPacket(a.cfg.gateway().String(), b.cfg.gateway().String(), 600)
			devs[0].out <- packet
			receivePacket(t, devs[1], packet)
			ca, _, _ := startClient(t, clients[0])
			cb, _, _ := startClient(t, clients[1])
			await(t, "dynamic clients assigned", func() bool { return len(a.Clients()) == 1 && len(b.Clients()) == 1 })
			aip, bip := a.Clients()[0].VPNIP, b.Clients()[0].VPNIP
			if aip == a.cfg.gateway().String() || bip == b.cfg.gateway().String() || !a.cfg.Mesh.local().Pool.Contains(netip.MustParseAddr(aip)) {
				t.Fatal("node IP allocated to a client")
			}
			packet = ipPacket(aip, bip, 900)
			ca.out <- packet
			receivePacket(t, cb, packet)
			packet = ipPacket(bip, aip, 100)
			cb.out <- packet
			receivePacket(t, ca, packet)
		})
	}
}
func TestMeshDynamicAddressTransit(t *testing.T) {
	servers, _, devs := meshFixtureWithSetup(t, 3, false, func(nodes []*Server) {
		dynamicMeshSetup(t, true)(nodes)
		nodes[0].mesh.dialTransport = func(ctx context.Context, n MeshMember, e string, c *tls.Config, s *Stats) (*meshConnection, error) {
			if n.ID == nodes[1].cfg.Mesh.ID {
				return nil, errors.New("direct edge unavailable")
			}
			return dialMeshTransport(ctx, n, e, c, s)
		}
	}, "tcp")
	a, b := servers[0], servers[1]
	await(t, "signed address learned through relay", func() bool { n, ok := a.cfg.Mesh.owner(b.cfg.gateway()); return ok && n.ID == b.cfg.Mesh.ID })
	route, ok := a.mesh.route(b.cfg.Mesh.ID)
	if !ok || route.hops != 2 {
		t.Fatal("missing transit route", a.MeshNodes())
	}
	packet := ipPacket(a.cfg.gateway().String(), b.cfg.gateway().String(), 700)
	want := bytes.Clone(packet)
	meshTransitPacket(want, packet)
	devs[0].out <- packet
	receivePacket(t, devs[1], want)
}
func TestMeshDynamicAddressValidation(t *testing.T) {
	servers, _, _ := meshFixtureWithSetup(t, 2, false, dynamicMeshSetup(t, false), "tcp")
	a, b := servers[0].cfg.Mesh, servers[1].cfg.Mesh
	now := time.Now()
	sign := func(id string, p netip.Prefix, ip netip.Addr, at time.Time) *meshAddressAdvertisement {
		m := &MeshConfig{ID: id, LocalNetwork: p, LocalIP: ip, TLS: b.TLS, addresses: &meshAddressState{}}
		ad, err := m.localAdvertisement(at)
		if err != nil {
			t.Fatal(err)
		}
		return ad
	}
	tests := []struct {
		name string
		ad   *meshAddressAdvertisement
	}{
		{"overlap", sign(b.ID, a.LocalNetwork, a.LocalIP, now.Add(time.Second))},
		{"outside envelope", sign(b.ID, netip.MustParsePrefix("192.168.5.0/24"), netip.MustParseAddr("192.168.5.1"), now.Add(time.Second))},
		{"identity forgery", sign(a.ID, b.LocalNetwork, b.LocalIP, now.Add(time.Second))},
		{"expiry", sign(b.ID, b.LocalNetwork, b.LocalIP, now.Add(-3*time.Minute))},
	}
	bad := sign(b.ID, b.LocalNetwork, b.LocalIP, now.Add(time.Second))
	bad.Signature = bytes.Clone(bad.Signature)
	bad.Signature[0] ^= 1
	tests = append(tests, struct {
		name string
		ad   *meshAddressAdvertisement
	}{"bad signature", bad})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := a.learnAddress(tc.ad, servers[0].cfg.Network, now); err == nil {
				t.Fatal("invalid advertisement accepted")
			}
		})
	}
	if owner, ok := a.owner(b.LocalIP); !ok || owner.ID != b.ID {
		t.Fatal("invalid update replaced good route")
	}
	fresh := sign(b.ID, b.LocalNetwork, b.LocalIP, now.Add(2*time.Second))
	if _, err := a.learnAddress(fresh, servers[0].cfg.Network, now); err != nil {
		t.Fatal(err)
	}
	stale := sign(b.ID, b.LocalNetwork, b.LocalIP, now)
	if changed, err := a.learnAddress(stale, servers[0].cfg.Network, now); changed || err != nil {
		t.Fatal("out-of-order retry disrupted route", err)
	}
	// Expiry removes ownership even if a stale topology entry still exists.
	copyConfig := *a
	expired := *fresh
	expired.Expires = time.Now().Add(-time.Second).UnixNano()
	copyConfig.addresses = &meshAddressState{local: a.local(), records: map[string]*meshAddressAdvertisement{b.ID: &expired}}
	remote, _ := a.member(b.ID)
	copyConfig.addresses.table.Store(&meshAddressTable{members: []MeshMember{a.local(), remote}})
	mesh := &meshNetwork{s: &Server{cfg: Config{Mesh: &copyConfig}}}
	mesh.publishAddresses(nil)
	if _, ok := copyConfig.owner(b.LocalIP); ok {
		t.Fatal("expired ownership retained")
	}
}

func TestMeshLocalAddressConfigurationAndReservation(t *testing.T) {
	m := &MeshConfig{ID: "node-a", Members: []MeshMember{{ID: "node-b", Endpoint: "192.0.2.2:8447"}}}
	network := netip.MustParsePrefix("10.77.0.0/16")
	for _, tc := range []struct{ prefix, ip string }{{"", ""}, {"10.78.1.0/24", ""}, {"10.77.1.1/24", ""}, {"10.77.1.0/24", "10.77.2.1"}, {"10.77.1.0/24", "10.77.1.0"}, {"10.77.1.0/24", "10.77.1.255"}} {
		c := *m
		if err := c.ConfigureAddresses(network, tc.prefix, tc.ip); err == nil {
			t.Fatalf("invalid local address accepted: %+v", tc)
		}
	}
	if err := m.ConfigureAddresses(network, "10.77.1.0/24", "10.77.1.3"); err != nil {
		t.Fatal(err)
	}
	if n, ok := m.member("node-a"); !ok || n.IP.String() != "10.77.1.3" {
		t.Fatal("local identity was not synthesized")
	}
	server := &Server{cfg: Config{Network: network, Mesh: m}, peers: map[netip.Addr]*peer{}}
	for i, want := range []string{"10.77.1.1", "10.77.1.2", "10.77.1.4"} {
		ip := server.allocateIPLocked(fmt.Sprint(i))
		if ip.String() != want {
			t.Fatalf("allocated %s, want %s", ip, want)
		}
		server.peers[ip] = &peer{id: fmt.Sprint(i)}
	}
	if _, err := DecodeMeshMembers([]byte(`[{"id":"node-b","endpoints":["tcp://192.0.2.2:8447"]}]`)); err != nil {
		t.Fatal("identity-only member rejected", err)
	}
}

func TestMeshCertificateSizedControlRemainsBounded(t *testing.T) {
	value := meshHello{ID: "node-a", Address: &meshAddressAdvertisement{Certificates: [][]byte{make([]byte, 5000)}}}
	var wire bytes.Buffer
	if err := writeJSON(&wire, value); err == nil {
		t.Fatal("unauthenticated control message limit was expanded")
	}
	if err := writeJSONLimit(&wire, value, 64<<10); err != nil {
		t.Fatal("mesh certificate chain does not fit", err)
	}
	var got meshHello
	if err := readJSONLimit(&wire, &got, 64<<10); err != nil || len(got.Address.Certificates[0]) != 5000 {
		t.Fatal("mesh control framing", err)
	}
}
