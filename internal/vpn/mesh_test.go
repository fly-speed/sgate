package vpn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func meshFixture(t *testing.T, count int, p2p bool, wires ...string) ([]*Server, []Config, []*memoryDevice) {
	return meshFixtureWithSetup(t, count, p2p, nil, wires...)
}
func meshFixtureWithSetup(t *testing.T, count int, p2p bool, setup func([]*Server), wires ...string) ([]*Server, []Config, []*memoryDevice) {
	t.Helper()
	network := netip.MustParsePrefix("10.77.0.0/16")
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mesh test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	seed := httptest.NewTLSServer(nil)
	t.Cleanup(seed.Close)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(seed.Certificate())
	var members []MeshMember
	for i := 0; i < count; i++ {
		members = append(members, MeshMember{ID: fmt.Sprintf("node-%d.test", i), IP: netip.MustParseAddr(fmt.Sprintf("10.77.0.%d", i+1)), Pool: netip.MustParsePrefix(fmt.Sprintf("10.77.%d.0/24", i+16)), Endpoints: []string{fmt.Sprintf("127.0.0.1:%d", 18000+i)}})
	}
	var servers []*Server
	var configs []Config
	var devices []*memoryDevice
	for i, n := range members {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{n.ID}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, k.Public(), caKey)
		if e != nil {
			t.Fatal(e)
		}
		cfg := Config{Address: "127.0.0.1:0", TLS: seed.TLS, Key: bytes.Repeat([]byte{23}, 32), Network: network, MTU: 1280, AllowClientToClient: true, Stats: &Stats{}, Mesh: &MeshConfig{ID: n.ID, Listen: "127.0.0.1:0", Members: members, TLS: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, RootCAs: roots, ClientCAs: roots}}}
		wire := "quic"
		if len(wires) > 0 {
			wire = wires[i%len(wires)]
		}
		if wire == "dual" {
			cfg.Mesh.TCPListen = "127.0.0.1:0"
		}
		if wire == "udp" {
			cfg.Mesh.Listen = ""
			cfg.Mesh.UDPListen = "127.0.0.1:0"
		}
		if wire == "tcp" || wire == "wss" || wire == "fallback" {
			cfg.Mesh.Listen = ""
			cfg.Mesh.TCPListen = "127.0.0.1:0"
		}
		if p2p {
			cfg.PeerListen = "127.0.0.1:0"
			cfg.UDPListen = "127.0.0.1:0"
		}
		dev := newMemoryDevice()
		s, e := ListenServer(cfg, dev)
		if e != nil {
			t.Fatal(e)
		}
		servers = append(servers, s)
		devices = append(devices, dev)
		client := Config{Address: s.Addr().String(), TLS: &tls.Config{RootCAs: clientRoots, ServerName: "127.0.0.1"}, Key: cfg.Key, Network: network, MTU: 1280, Stats: &Stats{}, RetryMin: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}
		if p2p {
			client.PeerMode = "auto"
			client.PeerInterface = "lo0"
			if runtime.GOOS == "linux" {
				client.PeerInterface = "lo"
			}
		}
		configs = append(configs, client)
	}
	for i, s := range servers {
		members[i].Endpoints[0] = s.mesh.listener.Addr().String()
		if len(wires) > 0 {
			if wires[i%len(wires)] == "fallback" {
				members[i].Endpoints = append(members[i].Endpoints, "wss://"+members[i].Endpoints[0])
				members[i].Endpoints[0] = "tcp://127.0.0.1:" + fmt.Sprint(1+i)
			} else {
				members[i].Endpoints[0] = wires[i%len(wires)] + "://" + members[i].Endpoints[0]
			}
		}
	}
	if setup != nil {
		setup(servers)
	}
	for i, node := range servers {
		m := node.cfg.Mesh
		if m.access != nil {
			continue
		}
		m.Members = append([]MeshMember(nil), m.Members...)
		m.access = &meshAccessPolicy{grants: map[string]MeshAccessGrant{}}
		for j, n := range m.Members {
			if n.ID == m.ID {
				continue
			}
			var index int
			for k, peer := range servers {
				if peer.cfg.Mesh.ID == n.ID {
					index = k
				}
			}

			m.Members[j].Key = fmt.Sprintf("%064x", index*100+i+1)
			m.access.grants[n.ID] = MeshAccessGrant{ID: n.ID, IP: "127.0.0.1", Key: fmt.Sprintf("%064x", i*100+index+1)}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, count)
	for _, s := range servers {
		go func(s *Server) { done <- s.Serve(ctx) }(s)
	}
	t.Cleanup(func() {
		cancel()
		for _, s := range servers {
			s.Close()
		}
		for range servers {
			select {
			case e := <-done:
				if e != nil {
					t.Error(e)
				}
			case <-time.After(5 * time.Second):
				t.Error("mesh server did not stop")
			}
		}
	})
	connected := func() (bool, string) {
		var graph []string
		for _, s := range servers {
			nodes := s.MeshNodes()
			for _, member := range s.cfg.Mesh.Members {
				found := false
				for _, n := range nodes {
					if n.ID == member.ID && n.Online {
						found = true
						break
					}
				}
				if !found {
					return false, ""
				}
			}
			for _, n := range nodes {
				if !n.Online {
					return false, ""
				}
				graph = append(graph, s.cfg.Mesh.ID+":"+n.ID)
			}
		}
		sort.Strings(graph)
		return true, strings.Join(graph, ",")
	}
	// Wait for a stable discovered graph as well as configured targets. Security
	// fixtures can intentionally exclude other nodes; they need not discover all.
	until := time.Now().Add(15 * time.Second)
	lastGraph := ""
	stableSince := time.Now()
	ready := false
	for time.Now().Before(until) {
		ok, graph := connected()
		if !ok || graph != lastGraph {
			stableSince = time.Now()
			lastGraph = graph
		}
		if ok && time.Since(stableSince) >= 100*time.Millisecond {
			ready = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !ready {
		var states [][]MeshSnapshot
		for _, s := range servers {
			states = append(states, s.MeshNodes())
		}
		t.Fatalf("mesh startup timed out: %+v", states)
	}
	return servers, configs, devices
}

func TestMeshServerAndCrossNodeClientTraffic(t *testing.T) {
	servers, configs, devices := meshFixture(t, 3, false)
	// Host-to-host traffic works before any client exists.
	for i := range servers {
		for j := range servers {
			if i == j {
				continue
			}
			p := ipPacket(servers[i].cfg.gateway().String(), servers[j].cfg.gateway().String(), 1200)
			devices[i].out <- p
			receivePacket(t, devices[j], p)
		}
	}
	a, _, _ := startClient(t, configs[0])
	b, _, _ := startClient(t, configs[1])
	await(t, "clients assigned", func() bool {
		return len(servers[0].Clients()) == 1 && len(servers[1].Clients()) == 1 && configs[0].Stats.active.Load() == 1 && configs[1].Stats.active.Load() == 1
	})
	aIP := servers[0].Clients()[0].VPNIP
	bIP := servers[1].Clients()[0].VPNIP
	if !servers[0].cfg.Mesh.local().Pool.Contains(netip.MustParseAddr(aIP)) || !servers[1].cfg.Mesh.local().Pool.Contains(netip.MustParseAddr(bIP)) {
		t.Fatal("client assigned outside its owner pool")
	}
	out := ipPacket(aIP, bIP, 1250)
	a.out <- out
	receivePacket(t, b, out)
	in := ipPacket(bIP, aIP, 100)
	b.out <- in
	receivePacket(t, a, in)
	// Clients can address a remote server's host without allow-private.
	host := ipPacket(aIP, servers[2].cfg.gateway().String(), 100)
	a.out <- host
	receivePacket(t, devices[2], host)
	reply := ipPacket(servers[2].cfg.gateway().String(), aIP, 100)
	devices[2].out <- reply
	receivePacket(t, a, reply)
	policy := servers[0].cfg.Live.Snapshot()
	policy.AllowClientToClient = false
	servers[0].cfg.Live.Update(policy)
	before := servers[0].cfg.Stats.Snapshot().Drops
	a.out <- out
	await(t, "cross-node client policy enforced", func() bool { return servers[0].cfg.Stats.Snapshot().Drops > before })
	// Server-server communication remains available with client sharing off.
	p := ipPacket("10.77.0.1", "10.77.0.2", 80)
	devices[0].out <- p
	receivePacket(t, devices[1], p)
	// A trusted server must not claim a source belonging to another server.
	before = servers[1].cfg.Stats.Snapshot().Drops
	servers[0].mesh.mu.Lock()
	link := servers[0].mesh.links[servers[1].cfg.Mesh.ID]
	servers[0].mesh.mu.Unlock()
	forged := ipPacket("10.77.0.3", "10.77.0.2", 80)
	if e := fragments(forged, 777, link.conn.SendDatagram); e != nil {
		t.Fatal(e)
	}
	await(t, "forged mesh source rejected", func() bool { return servers[1].cfg.Stats.Snapshot().Drops > before })
	// An unrelated node going down does not disconnect A-B.
	servers[2].Close()
	devices[0].out <- p
	receivePacket(t, devices[1], p)
	// Restart at the advertised endpoint and verify automatic mesh recovery.
	restartConfig := servers[2].cfg
	meshCopy := *restartConfig.Mesh
	meshCopy.Listen = meshCopy.local().Endpoints[0]
	restartConfig.Mesh = &meshCopy
	restartDevice := newMemoryDevice()
	restarted, e := ListenServer(restartConfig, restartDevice)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- restarted.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		restarted.Close()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(5 * time.Second):
			t.Error("restarted mesh node did not stop")
		}
	})
	await(t, "restarted mesh reconnected", func() bool {
		for _, n := range restarted.MeshNodes() {
			if !n.Online {
				return false
			}
		}
		return true
	})
	recovery := ipPacket("10.77.0.3", "10.77.0.1", 100)
	restartDevice.out <- recovery
	receivePacket(t, devices[0], recovery)
}

func TestMeshAllTransportsAndRecovery(t *testing.T) {
	for _, wires := range [][]string{{"quic"}, {"udp"}, {"tcp"}, {"wss"}, {"quic", "udp", "tcp", "wss"}, {"fallback"}} {
		t.Run(fmt.Sprint(wires), func(t *testing.T) {
			count := max(2, len(wires))
			servers, configs, devices := meshFixture(t, count, false, wires...)
			for i := range servers {
				for j := range servers {
					if i == j {
						continue
					}
					packet := ipPacket(servers[i].cfg.gateway().String(), servers[j].cfg.gateway().String(), 1250)
					devices[i].out <- packet
					receivePacket(t, devices[j], packet)
				}
			}
			a, _, _ := startClient(t, configs[0])
			b, _, _ := startClient(t, configs[1])
			await(t, "clients ready", func() bool { return configs[0].Stats.Snapshot().Active == 1 && configs[1].Stats.Snapshot().Active == 1 })
			clients := []string{servers[0].Clients()[0].VPNIP, servers[1].Clients()[0].VPNIP}
			packet := ipPacket(clients[0], clients[1], 1250)
			a.out <- packet
			receivePacket(t, b, packet)
			first := servers[0].mesh
			id := servers[1].cfg.Mesh.ID
			first.mu.Lock()
			old := first.links[id]
			first.mu.Unlock()
			old.conn.CloseWithError(0, "test mesh outage")
			await(t, "mesh transport recovered", func() bool {
				first.mu.Lock()
				defer first.mu.Unlock()
				return first.links[id] != nil && first.links[id] != old
			})
			a.out <- packet
			receivePacket(t, b, packet)
			if configs[0].Stats.Snapshot().Connections != 1 || configs[1].Stats.Snapshot().Connections != 1 {
				t.Fatal("mesh recovery rebuilt client sessions")
			}
		})
	}
}

func TestMeshConfigurationAndNetworkIsolation(t *testing.T) {
	servers, _, _ := meshFixture(t, 1, false)
	m := *servers[0].cfg.Mesh
	m.Members = append([]MeshMember(nil), m.Members...)
	m.Members = append(m.Members, m.Members[0])
	if m.validate(servers[0].cfg.Network) == nil {
		t.Fatal("duplicate member accepted")
	}
	var calls []string
	run := func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+fmt.Sprint(args))
		return "", nil
	}
	o := NetworkOptions{MeshOnly: true, Server: true, NodeIP: netip.MustParseAddr("10.77.0.1"), Network: servers[0].cfg.Network, Interface: "utun99", MTU: 1280}
	undo, e := applyMeshNetwork(o, run)
	if e != nil {
		t.Fatal(e)
	}
	undo()
	for _, c := range calls {
		for _, forbidden := range []string{"pfctl", "sysctl", "resolvectl", "0.0.0.0/1", "128.0.0.0/1", "default"} {
			if bytes.Contains([]byte(c), []byte(forbidden)) {
				t.Fatalf("mesh-only changed external network: %s", c)
			}
		}
	}
}

func TestMeshCrossNodeP2P(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "mixed"} {
		t.Run(wire, func(t *testing.T) {
			servers, configs, _ := meshFixture(t, 2, true)
			for i := range configs {
				if wire == "udp" || (wire == "mixed" && i == 0) {
					configs[i].Transport = "udp"
					configs[i].Address = servers[i].UDPAddr().String()
				}
			}
			a, _, _ := startClient(t, configs[0])
			b, _, _ := startClient(t, configs[1])
			await(t, "clients online", func() bool {
				return len(servers[0].Clients()) == 1 && len(servers[1].Clients()) == 1 && configs[0].Stats.active.Load() == 1 && configs[1].Stats.active.Load() == 1 && configs[0].Stats.Snapshot().Active == 1 && configs[1].Stats.Snapshot().Active == 1
			})
			aIP := servers[0].Clients()[0].VPNIP
			bIP := servers[1].Clients()[0].VPNIP
			p := ipPacket(aIP, bIP, 1250)
			a.out <- p
			receivePacket(t, b, p)
			await(t, "cross-node direct connection", func() bool {
				return configs[0].Stats.Snapshot().DirectActive == 1 && configs[1].Stats.Snapshot().DirectActive == 1
			})
			before := servers[0].cfg.Stats.Snapshot().OverlayTX
			a.out <- p
			receivePacket(t, b, p)
			q := ipPacket(bIP, aIP, 100)
			b.out <- q
			receivePacket(t, a, q)
			if servers[0].cfg.Stats.Snapshot().OverlayTX != before {
				t.Fatal("direct traffic crossed a mesh server")
			}
			if configs[0].Stats.Snapshot().DirectTX == 0 || configs[1].Stats.Snapshot().DirectTX == 0 {
				t.Fatal("direct counters not updated")
			}
			policy := servers[1].cfg.Live.Snapshot()
			policy.AllowClientToClient = false
			servers[1].cfg.Live.Update(policy)
			await(t, "direct authorization revoked", func() bool {
				return configs[0].Stats.Snapshot().DirectActive == 0 && configs[1].Stats.Snapshot().DirectActive == 0
			})

		})
	}
}

// A valid chain does not authorize dialing a different node identity. Exercise
// the same check over each encrypted transport, including certificate DTLS.
func TestMeshTransportRejectsWrongIdentity(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			servers, _, _ := meshFixture(t, 2, false, wire)
			expected := servers[1].cfg.Mesh.local()
			expected.ID = "wrong-node.test"
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			c, err := dialMeshTransport(ctx, expected, expected.endpoints()[0], servers[0].cfg.Mesh.TLS, &Stats{})
			if err == nil {
				c.CloseWithError(0, "test finished")
				t.Fatal("accepted wrong certificate identity")
			}
		})
	}
}

func TestMeshTransportBurst(t *testing.T) {
	for _, wire := range []string{"udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			servers, _, devices := meshFixture(t, 2, false, wire)
			from, to := servers[0].cfg.Mesh.local().IP.String(), servers[1].cfg.Mesh.local().IP.String()
			packets := make([][]byte, 48)
			for i := range packets {
				packets[i] = ipPacket(from, to, 1250)
				packets[i][len(packets[i])-1] = byte(i)
				devices[0].out <- packets[i]
			}
			for _, p := range packets {
				receivePacket(t, devices[1], p)
			}
		})
	}
}

func TestMeshTransitAndDirectRecovery(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			var block atomic.Bool
			block.Store(true)
			servers, configs, devices := meshFixtureWithSetup(t, 3, true, func(nodes []*Server) {
				nodes[0].cfg.Mesh.Members[2].Relay = true
				nodes[1].cfg.Mesh.Members = append([]MeshMember(nil), nodes[1].cfg.Mesh.Members...)
				nodes[1].cfg.Mesh.Members[0].Endpoints = nil
				nodes[0].mesh.dialTransport = func(ctx context.Context, n MeshMember, e string, c *tls.Config, s *Stats) (*meshConnection, error) {
					if n.ID == nodes[1].cfg.Mesh.ID && block.Load() {
						return nil, errors.New("test direct edge unavailable")
					}
					return dialMeshTransport(ctx, n, e, c, s)
				}
			}, wire)
			a, b, c := servers[0], servers[1], servers[2]
			route, ok := a.mesh.route(b.cfg.Mesh.ID)
			if !ok || route.hops != 2 || route.next != c.cfg.Mesh.ID {
				t.Fatal("missing A-C-B route", a.MeshNodes())
			}
			original := ipPacket(a.cfg.gateway().String(), b.cfg.gateway().String(), 1250)
			expected := append([]byte(nil), original...)
			if !meshTransitPacket(expected, original) {
				t.Fatal("TTL")
			}
			devices[0].out <- original
			receivePacket(t, devices[1], expected)
			if original[8] != 64 || expected[8] != 63 {
				t.Fatal("transit mutated borrowed origin")
			}
			// Cross-node P2P authorization and ICE signaling must traverse C too.
			ca, _, _ := startClient(t, configs[0])
			cb, _, _ := startClient(t, configs[1])
			await(t, "clients online", func() bool { return len(a.Clients()) == 1 && len(b.Clients()) == 1 })
			packet := ipPacket(a.Clients()[0].VPNIP, b.Clients()[0].VPNIP, 1200)
			transit := append([]byte(nil), packet...)
			meshTransitPacket(transit, packet)
			delivered := false
			until := time.Now().Add(5 * time.Second)
			for !delivered && time.Now().Before(until) {
				ca.out <- packet
				select {
				case got := <-cb.in:
					if !bytes.Equal(got, transit) && !bytes.Equal(got, packet) {
						t.Fatal("corrupt transit packet")
					}
					delivered = true
				case <-time.After(100 * time.Millisecond):
				}
			}
			if !delivered {
				t.Fatal("transit client warmup failed", a.MeshNodes(), b.MeshNodes(), c.cfg.Stats.Snapshot())
			}

			await(t, "P2P signaling over transit", func() bool {
				return configs[0].Stats.Snapshot().DirectActive == 1 && configs[1].Stats.Snapshot().DirectActive == 1
			})
			ca.out <- packet
			receivePacket(t, cb, packet)
			// A low TTL cannot loop or escape the transit router.
			ttl := ipPacket(a.cfg.gateway().String(), b.cfg.gateway().String(), 80)
			ttl[8] = 1
			before := c.cfg.Stats.Snapshot().Drops
			devices[0].out <- ttl
			await(t, "expired transit TTL rejected", func() bool { return c.cfg.Stats.Snapshot().Drops > before })
			// Recover direct edge without replacing either client's primary VPN.
			block.Store(false)
			await(t, "direct edge preferred", func() bool { r, ok := a.mesh.route(b.cfg.Mesh.ID); return ok && r.hops == 1 })
			devices[0].out <- original
			receivePacket(t, devices[1], original)
			if configs[0].Stats.Snapshot().Connections != 1 || configs[1].Stats.Snapshot().Connections != 1 {
				t.Fatal("routing rebuilt client VPN")
			}
			// Removing C must withdraw relay reachability, not preserve a stale route.
			block.Store(true)
			a.mesh.mu.Lock()
			direct := a.mesh.links[b.cfg.Mesh.ID]
			a.mesh.mu.Unlock()
			direct.conn.CloseWithError(0, "test direct cut")
			await(t, "transit reselected", func() bool { r, ok := a.mesh.route(b.cfg.Mesh.ID); return ok && r.hops == 2 })
			c.Close()
			await(t, "transit withdrawn", func() bool { _, ok := a.mesh.route(b.cfg.Mesh.ID); return !ok })
		})
	}
}
func TestMeshTransitChecksum(t *testing.T) {
	p := ipPacket("10.77.0.1", "10.77.0.2", 80)
	dst := make([]byte, len(p))
	if !meshTransitPacket(dst, p) {
		t.Fatal("TTL")
	}
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	if sum != 65535 {
		t.Fatal("invalid forwarded checksum", sum)
	}
}
