package vpn

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/turn/v5"
)

func awaitICE(t *testing.T, label string, fn func() bool) {
	t.Helper()
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout: " + label)
}

func TestICETURNTransportsAndRelayFallback(t *testing.T) {
	for _, protocol := range []string{"udp", "tcp", "tls", "auto-udp", "auto-tcp", "auto-tls"} {
		t.Run(protocol, func(t *testing.T) {
			cfg := &TURNConfig{PublicIP: netip.MustParseAddr("127.0.0.1"), Realm: "test", MinPort: 30000, MaxPort: 60000, allowLoopback: true, keys: map[string][]byte{"alice": turn.GenerateAuthKey("alice", "test", "test-password-123")}}
			protocol, auto := strings.CutPrefix(protocol, "auto-")
			if auto {
				cfg.keys = nil
			}
			switch protocol {
			case "udp":
				cfg.Listen = "127.0.0.1:0"
			case "tcp":
				cfg.TCPListen = "127.0.0.1:0"
			case "tls":
				cfg.TLSListen = "127.0.0.1:0"
			}
			s, c, _ := fixtureWire(t, 3, NoiseConfig{}, "udp", func(c *Config) { c.AllowClientToClient = true; c.PeerListen = "127.0.0.1:0"; c.TURN = cfg })
			c.TURN = nil
			c.PeerMode = "auto"
			c.PeerInterface, _ = choosePeerInterface(c)
			status := s.TURNStatus()
			url := "turn:" + status.UDP + "?transport=udp"
			if protocol == "tcp" {
				url = "turn:" + status.TCP + "?transport=tcp"
			}
			if protocol == "tls" {
				url = "turns:" + status.TLS + "?transport=tcp"
			}
			c.ICE = ICEConfig{Policy: "relay", Servers: []ICEServer{{URLs: []string{url}, Username: "alice", Credential: "test-password-123", roots: c.TLS.RootCAs}}}
			if auto {
				c.ICE.Servers = nil
			}
			second := c
			second.ClientIP = netip.MustParseAddr("10.77.0.3")
			second.Stats = &Stats{}
			a, stopA, _ := startClient(t, c)
			b, stopB, _ := startClient(t, second)
			awaitICE(t, "primary connected", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
			p := ipPacket("10.77.0.2", "10.77.0.3", 1250)
			a.out <- p
			receivePacket(t, b, p)
			awaitICE(t, "TURN candidate selected", func() bool { return c.Stats.Snapshot().DirectActive == 1 && second.Stats.Snapshot().DirectActive == 1 })
			awaitICE(t, "TURN path telemetry", func() bool {
				for _, p := range c.Stats.PeerPaths() {
					if p.State == "turn" {
						return true
					}
				}
				return false
			})
			if s.TURNStatus().Allocations < 2 {
				t.Fatal("ICE did not create real TURN allocations")
			}
			before := s.cfg.Stats.Snapshot().RX
			a.out <- p
			receivePacket(t, b, p)
			if s.cfg.Stats.Snapshot().RX != before {
				t.Fatal("TURN traffic used primary VPN relay")
			}
			s.turn.close()
			awaitICE(t, "TURN loss closes direct path", func() bool { return c.Stats.Snapshot().DirectActive == 0 && second.Stats.Snapshot().DirectActive == 0 })
			a.out <- p
			receivePacket(t, b, p)
			if s.cfg.Stats.Snapshot().RX <= before {
				t.Fatal("TURN loss did not fall back to primary relay")
			}
			if c.Stats.Snapshot().Connections != 1 {
				t.Fatal("TURN failure rebuilt the primary session")
			}
			if auto {
				stopA()
				stopB()
				awaitICE(t, "session TURN credentials removed", func() bool {
					empty := true
					s.turn.sessions.Range(func(_, _ any) bool { empty = false; return false })
					return empty
				})
			}
		})
	}
}

func TestStandardSTUNBinding(t *testing.T) {
	s, _, _ := fixtureWire(t, 2, NoiseConfig{}, "quic", func(c *Config) { c.PeerListen = "127.0.0.1:0" })
	checkSTUNBinding(t, s.peerListener.Addr().String(), nil)
}

func checkSTUNBinding(t *testing.T, address string, forwarded *net.UDPAddr) {
	t.Helper()
	socket, e := net.Dial("udp4", address)
	if e != nil {
		t.Fatal(e)
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(3 * time.Second))
	request := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	if _, e = socket.Write(request.Raw); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 2048)
	n, e := socket.Read(b)
	if e != nil {
		t.Fatal(e)
	}
	response := &stun.Message{Raw: b[:n]}
	if e = response.Decode(); e != nil {
		t.Fatal(e)
	}
	if response.TransactionID != request.TransactionID || response.Type != stun.BindingSuccess {
		t.Fatal("invalid Binding response")
	}
	if e = stun.Fingerprint.Check(response); e != nil {
		t.Fatal(e)
	}
	var mapped stun.XORMappedAddress
	if e = mapped.GetFrom(response); e != nil {
		t.Fatal(e)
	}
	local := socket.LocalAddr().(*net.UDPAddr)
	if forwarded != nil {
		local = forwarded
	}
	if mapped.Port != local.Port || !mapped.IP.Equal(local.IP) {
		t.Fatal("wrong reflexive address")
	}
}

func TestAutomaticNetworkReconnectPreservesDeviceAndIP(t *testing.T) {
	for _, protocol := range []string{"udp", "quic", "tcp", "wss"} {
		t.Run(protocol, func(t *testing.T) {
			_, c, _ := fixtureWire(t, 3, NoiseConfig{}, protocol, func(c *Config) { c.AllowClientToClient = true })
			var revision atomic.Int64
			revision.Store(1)
			c.peerNetwork = func() (peerNetworkState, error) {
				return peerNetworkState{Interface: "test", Signature: fmt.Sprint(revision.Load())}, nil
			}
			c.ClientIP = netip.Addr{}
			c.RetryMin = 30 * time.Second
			c.RetryMax = 30 * time.Second
			var last atomic.Pointer[netip.Addr]
			c.Assigned = func(ip netip.Addr) { v := ip; last.Store(&v) }
			var setups, undos atomic.Int32
			c.Connected = func() (func(), error) {
				if setups.Add(1) == 2 {
					return nil, errors.New("new physical gateway not ready yet")
				}
				return func() { undos.Add(1) }, nil
			}
			a, _, _ := startClient(t, c)
			awaitICE(t, "initial connection", func() bool { return c.Stats.Snapshot().Connections == 1 && last.Load() != nil })
			first := *last.Load()
			second := c
			second.peerNetwork = nil
			second.Assigned = nil
			second.Connected = nil
			second.ClientIP = netip.MustParseAddr("10.77.0.3")
			second.Stats = &Stats{}
			b, _, _ := startClient(t, second)
			awaitICE(t, "second client", func() bool { return second.Stats.Snapshot().Active == 1 })
			revision.Store(2)
			awaitICE(t, "automatic network reconnect", func() bool { return c.Stats.Snapshot().Connections >= 2 && c.Stats.Snapshot().Active == 1 })
			if *last.Load() != first || setups.Load() < 2 || undos.Load() < 1 || c.Stats.Snapshot().NetworkChanges != 1 {
				t.Fatal("assignment/routes not restored", c.Stats.Snapshot(), setups.Load(), undos.Load())
			}
			p := ipPacket(first.String(), second.ClientIP.String(), 1200)
			a.out <- p
			receivePacket(t, b, p)
		})
	}
}

func TestQualitySelectionHysteresisAndLoss(t *testing.T) {
	now := time.Now()
	q := peerQuality{direct: pathMeasurements{RTT: 10 * time.Millisecond, Samples: 10}, relay: pathMeasurements{RTT: 30 * time.Millisecond, Samples: 10}}
	sample := func(at time.Time) { q.direct.Samples++; q.relay.Samples++; q.selectPath(at) }
	sample(now)
	if q.useRelay {
		t.Fatal("slower relay selected")
	}
	q.direct.Loss = .25
	sample(now)
	for j := 0; j < 20; j++ {
		q.selectPath(now.Add(time.Duration(j) * time.Second))
	}
	if q.useRelay || q.better != 1 {
		t.Fatal("stale measurements counted as independent evidence")
	}
	// Updating only one path must not count another paired observation.
	q.direct.Samples++
	q.selectPath(now)
	if q.better != 1 {
		t.Fatal("one-sided measurement counted")
	}
	sample(now)
	if q.useRelay {
		t.Fatal("switched without three fresh observations")
	}
	sample(now)
	if !q.useRelay {
		t.Fatal("lossy direct path not replaced")
	}
	q.direct.Loss = 0
	for j := 0; j < 10; j++ {
		sample(now.Add(5 * time.Second))
	}
	if !q.useRelay {
		t.Fatal("hold-down ignored")
	}
	sample(now.Add(11 * time.Second))
	if q.useRelay {
		t.Fatal("recovered direct path not selected")
	}
}

func TestICECredentialFilesAndReloadFingerprint(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	fs.Set("vpn-peer-mode", "auto")
	fs.Set("vpn-tls-skip-verify", "false")
	fs.Set("vpn-ice-policy", "relay")
	p := filepath.Join(t.TempDir(), "ice.json")
	fs.Set("vpn-ice-servers-file", p)
	write := func(password string) {
		t.Helper()
		if e := os.WriteFile(p, []byte(fmt.Sprintf(`[{"urls":["turn:relay.example:3478?transport=udp"],"username":"alice","credential":%q}]`, password)), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("first-password")
	a, e := Prepare("client", fs)
	if e != nil {
		t.Fatal(e)
	}
	write("second-password")
	b, e := Prepare("client", fs)
	if e != nil {
		t.Fatal(e)
	}
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("credential rotation ignored")
	}
	if bytes.Contains([]byte(b.Fingerprint), []byte("second-password")) {
		t.Fatal("credential exposed")
	}
	fs.Set("vpn-ice-policy", "invalid")
	if _, e = Prepare("client", fs); e == nil {
		t.Fatal("invalid policy accepted")
	}
}

func BenchmarkOverlayPooledQueue(b *testing.B) {
	l := &overlayLink{ctx: context.Background(), queue: make(chan *overlayPacket, 1), stats: &Stats{}}
	p := make([]byte, 1280)
	l.send(p)
	overlayPackets.Put(<-l.queue)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		l.send(p)
		overlayPackets.Put(<-l.queue)
	}
}

type delayedICENet struct {
	transport.Net
	delay *atomic.Bool
}

func (n *delayedICENet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	c, e := n.Net.ListenUDP(network, addr)
	if e != nil {
		return nil, e
	}
	return &delayedICEUDP{UDPConn: c, delay: n.delay}, nil
}

type delayedICEUDP struct {
	transport.UDPConn
	delay *atomic.Bool
}

func (c *delayedICEUDP) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, e := c.UDPConn.ReadFrom(p)
	if e == nil && c.delay.Load() {
		time.Sleep(40 * time.Millisecond)
	}
	return n, a, e
}

func TestMeasuredQualitySwitchesToPrimaryRelay(t *testing.T) {
	s, c := udpPeerFixture(t)
	var delay atomic.Bool
	n, e := newICEPhysicalNet(c)
	if e != nil {
		t.Fatal(e)
	}
	c.iceNet = &delayedICENet{Net: n, delay: &delay}
	second := c
	second.iceNet = nil
	second.ClientIP = netip.MustParseAddr("10.77.0.3")
	second.Stats = &Stats{}
	a, _, _ := startClient(t, c)
	b, _, _ := startClient(t, second)
	awaitICE(t, "connected", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
	p := ipPacket("10.77.0.2", "10.77.0.3", 100)
	a.out <- p
	receivePacket(t, b, p)
	awaitICE(t, "direct established", func() bool { return c.Stats.Snapshot().DirectActive == 1 })
	delay.Store(true)
	awaitICE(t, "measured relay advantage", func() bool {
		for _, p := range c.Stats.PeerPaths() {
			if p.State == "relay" && p.DirectRTTMS > 20 && p.RelayRTTMS > 0 {
				return true
			}
		}
		return false
	})
	if c.Stats.Snapshot().DirectActive != 1 {
		t.Fatal("test lost direct connection instead of selecting by quality")
	}
	before := s.cfg.Stats.Snapshot().RX
	a.out <- p
	receivePacket(t, b, p)
	if s.cfg.Stats.Snapshot().RX <= before {
		t.Fatal("quality decision did not change actual dispatch")
	}
	if c.Stats.Snapshot().Connections != 1 {
		t.Fatal("quality selection reconnected primary session")
	}
}

func TestOverlayQueueOwnsPacketMemory(t *testing.T) {
	l := &overlayLink{ctx: context.Background(), queue: make(chan *overlayPacket, 1), stats: &Stats{}}
	p := bytes.Repeat([]byte{7}, 1280)
	l.send(p)
	p[0] = 99
	owned := <-l.queue
	defer overlayPackets.Put(owned)
	if owned.data[0] != 7 || owned.n != len(p) {
		t.Fatal("borrowed caller buffer across asynchronous send")
	}
}

func TestTURNTLSRejectsUntrustedCertificate(t *testing.T) {
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	c := Config{Address: seed.Listener.Addr().String()}
	n, e := newICEPhysicalNet(c)
	if e != nil {
		t.Fatal(e)
	}
	server := ICEServer{URLs: []string{"turns:" + c.Address + "?transport=tcp"}, roots: x509.NewCertPool()}
	proxy, e := newICETURNProxy(n, ICEConfig{Servers: []ICEServer{server}}, context.Background())
	if e != nil {
		t.Fatal(e)
	}
	conn, e := proxy.Dial("udp4", c.Address)
	if e == nil {
		conn.Close()
		t.Fatal("untrusted TURN TLS certificate accepted")
	}
	server.roots.AddCert(seed.Certificate())
	proxy, e = newICETURNProxy(n, ICEConfig{Servers: []ICEServer{server}}, context.Background())
	if e != nil {
		t.Fatal(e)
	}
	conn, e = proxy.Dial("udp4", c.Address)
	if e != nil {
		t.Fatal("trusted TURN TLS certificate rejected:", e)
	}
	conn.Close()
}

func TestPeerSignalWithoutRegistrationIsIgnored(t *testing.T) {
	s, c, _ := fixtureWire(t, 2, NoiseConfig{}, "quic")
	p := &peer{ip: c.ClientIP}
	signal := &peerSignal{Kind: "candidate", Serial: 1, Generation: "0123456789abcdef0123456789abcdef", Candidate: "invalid"}
	if e := s.routePeerSignal(p, peerMessage{Kind: "signal", Signal: signal}); e != nil {
		t.Fatal(e)
	}
}

func BenchmarkPeerCachedDispatch(b *testing.B) {
	m := &peerClient{ctx: context.Background(), c: Config{Network: netip.MustParsePrefix("10.77.0.0/24"), MTU: 1280}}
	l := &overlayLink{ctx: context.Background(), queue: make(chan *overlayPacket, 1), stats: &Stats{}}
	r := &peerRoute{}
	r.link.Store(l)
	deadline := time.Now().Add(time.Hour)
	r.lease.Store(&deadline)
	m.routes.Store(netip.MustParseAddr("10.77.0.3"), r)
	p := ipPacket("10.77.0.2", "10.77.0.3", 1280)
	m.send(p)
	overlayPackets.Put(<-l.queue)
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	b.ResetTimer()
	for range b.N {
		m.send(p)
		overlayPackets.Put(<-l.queue)
	}
}

// Eight packets in flight exercises encryption, ICE, fragmentation and TUN
// delivery without turning an unreliable bounded queue into a loss benchmark.
func BenchmarkICEEncryptedLoopback(b *testing.B) {
	_, c, _ := fixtureWire(b, 3, NoiseConfig{}, "udp", func(c *Config) { c.AllowClientToClient = true; c.PeerListen = "127.0.0.1:0" })
	c.PeerMode = "auto"
	c.PeerInterface, _ = choosePeerInterface(c)
	second := c
	second.ClientIP = netip.MustParseAddr("10.77.0.3")
	second.Stats = &Stats{}
	a, _, _ := startClient(b, c)
	receiver, _, _ := startClient(b, second)
	wait := func(fn func() bool) {
		b.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !fn() {
			if time.Now().After(deadline) {
				b.Fatal("ICE benchmark setup timed out")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait(func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
	packet := ipPacket("10.77.0.2", "10.77.0.3", 1280)
	a.out <- packet
	receive := func() {
		b.Helper()
		select {
		case p := <-receiver.in:
			if !bytes.Equal(packet, p) {
				b.Fatal("corrupt encrypted delivery")
			}
		case <-time.After(5 * time.Second):
			b.Fatal("encrypted packet delivery timed out")
		}
	}
	receive()
	wait(func() bool { return c.Stats.Snapshot().DirectActive == 1 && second.Stats.Snapshot().DirectActive == 1 })
	b.SetBytes(int64(8 * len(packet)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for range 8 {
			a.out <- packet
		}
		for range 8 {
			receive()
		}
	}
	b.StopTimer()
}

func TestICENegotiatedTCPStreamAndDatagrams(t *testing.T)    { testICETCPDataTransport(t, false) }
func TestICENegotiatedLANTLSDataAndDatagrams(t *testing.T)   { testICETCPDataTransport(t, true) }
func TestICELANTCPFailureFallsBackToQUICStream(t *testing.T) { testICETCPDataTransport(t, true, true) }
func TestLANDTLSWithTCPFilteredRemainsDirect(t *testing.T) {
	testICETCPDataTransport(t, true, true, true)
}
func TestICEHybridLANDirectionalData(t *testing.T) {
	testICETCPDataTransport(t, true, false, true, false, true)
}
func TestICENegotiatedLANDTLSDataAndDatagrams(t *testing.T) {
	testICETCPDataTransport(t, true, false, true)
}
func TestICELANUDPFailureFallsBackToTLS(t *testing.T) {
	testICETCPDataTransport(t, true, false, true, true)
}
func TestICENegotiatedStripedLANTCP(t *testing.T) {
	testICETCPDataTransport(t, true, false, true, false, true, true)
}
func TestICEStripedExtraFailureKeepsSingleTLS(t *testing.T) {
	testICETCPDataTransport(t, true, false, true, true, true, true, true)
}
func testICETCPDataTransport(t *testing.T, lan bool, blocked ...bool) {
	s, c := udpPeerFixture(t)
	c.peerLANTest = lan
	c.peerLANUDPTest = len(blocked) > 1 && blocked[1]
	c.peerLANMultiTCPTest = len(blocked) > 4 && blocked[4]
	defer func() {
		if t.Failed() {
			t.Logf("initiator paths: %+v", c.Stats.PeerPaths())
		}
	}()
	second := c
	second.ClientIP = netip.MustParseAddr("10.77.0.3")
	second.Stats = &Stats{}
	second.peerLANPreferTCPTest = len(blocked) > 3 && blocked[3]
	blockedTCP := len(blocked) > 0 && blocked[0]
	if blockedTCP {
		n, e := newICEPhysicalNet(second)
		if e != nil {
			t.Fatal(e)
		}
		second.iceNet = &blockedLANTCPNet{n}
	}
	blockedUDP := len(blocked) > 2 && blocked[2]
	if blockedUDP {
		n, e := newICEPhysicalNet(second)
		if e != nil {
			t.Fatal(e)
		}
		second.iceNet = &blockedLANUDPNet{n}
	}
	if len(blocked) > 5 && blocked[5] {
		n := second.iceNet
		if n == nil {
			n, _ = newICEPhysicalNet(second)
		}
		second.iceNet = &failExtraTCPNet{Net: n}
	}
	a, _, _ := startClient(t, c)
	b, _, _ := startClient(t, second)
	awaitICE(t, "primary", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
	warm := ipPacket("10.77.0.2", "10.77.0.3", 100)
	a.out <- warm
	receivePacket(t, b, warm)
	awaitICE(t, "TCP stream negotiated", func() bool {
		for _, p := range c.Stats.PeerPaths() {
			expected := "quic-stream-tcp"
			if lan && !blockedTCP {
				expected = "tls-tcp"
			}
			if c.peerLANUDPTest && !blockedUDP {
				expected = "dtls-udp"
			}
			if c.peerLANMultiTCPTest {
				expected = "tls-tcp"
			}
			if p.DataTransport == expected {
				if c.peerLANMultiTCPTest {
					want := 4
					if len(blocked) > 5 && blocked[5] {
						want = 1
					}
					if p.TCPDataLanes != want {
						continue
					}
				}
				return true
			}
		}
		return false
	})
	before := s.cfg.Stats.Snapshot().RX
	// A direct SYN must retain its full TUN-sized MSS and valid checksums.
	syn := tcpSYN([]byte{2, 4, 4, 216}, false, 2, nil)
	copy(syn[16:20], []byte{10, 77, 0, 3})
	syn[10], syn[11], syn[36], syn[37] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(syn[10:12], testChecksum(syn[:20]))
	binary.BigEndian.PutUint16(syn[36:38], testTCPChecksum(syn))
	a.out <- syn
	receivePacket(t, b, syn)
	for j := 0; j < 32; j++ {
		p := tcpSYN(nil, false, 0x18, bytes.Repeat([]byte{byte(j)}, 1240))
		copy(p[16:20], []byte{10, 77, 0, 3})
		p[10], p[11], p[36], p[37] = 0, 0, 0, 0
		binary.BigEndian.PutUint16(p[10:12], testChecksum(p[:20]))
		binary.BigEndian.PutUint16(p[36:38], testTCPChecksum(p))
		a.out <- p
		receivePacket(t, b, p)
		if second.peerLANPreferTCPTest {
			reverse := bytes.Clone(p)
			copy(reverse[12:16], []byte{10, 77, 0, 3})
			copy(reverse[16:20], []byte{10, 77, 0, 2})
			reverse[10], reverse[11], reverse[36], reverse[37] = 0, 0, 0, 0
			binary.BigEndian.PutUint16(reverse[10:12], testChecksum(reverse[:20]))
			binary.BigEndian.PutUint16(reverse[36:38], testTCPChecksum(reverse))
			b.out <- reverse
			receivePacket(t, a, reverse)
		}
		ack := tcpSYN(nil, false, 0x10, nil)
		copy(ack[12:16], []byte{10, 77, 0, 3})
		copy(ack[16:20], []byte{10, 77, 0, 2})
		ack[10], ack[11], ack[36], ack[37] = 0, 0, 0, 0
		binary.BigEndian.PutUint16(ack[10:12], testChecksum(ack[:20]))
		binary.BigEndian.PutUint16(ack[36:38], testTCPChecksum(ack))
		b.out <- ack
		receivePacket(t, a, ack)
		// UDP stays on datagrams while stream delivery is active.
		a.out <- warm
		receivePacket(t, b, warm)
	}
	if second.peerLANPreferTCPTest {
		awaitICE(t, "other direction selected TLS", func() bool {
			paths := second.Stats.PeerPaths()
			return len(paths) == 1 && paths[0].DataTransport == "tls-tcp"
		})
	}
	if s.cfg.Stats.Snapshot().RX != before {
		t.Fatal("direct stream crossed primary relay")
	}
}

type blockedLANTCPNet struct{ transport.Net }

func (n *blockedLANTCPNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, errors.New("test TCP filtered")
}
func (n *blockedLANTCPNet) Dial(network, address string) (net.Conn, error) {
	if network == "tcp" {
		return nil, errors.New("test TCP filtered")
	}
	return n.Net.Dial(network, address)
}

func TestNativeTCPQualityPreservesBulkThroughputAndFailsOver(t *testing.T) {
	now := time.Now()
	q := peerQuality{nativeTCP: true, direct: pathMeasurements{RTT: 80 * time.Millisecond, Samples: 10}, relay: pathMeasurements{RTT: 50 * time.Millisecond, Samples: 10}}
	sample := func(at time.Time) { q.direct.Samples++; q.relay.Samples++; q.selectPath(at) }
	for j := 0; j < 3; j++ {
		sample(now)
	}
	if !q.useRelay || q.tcpUseRelay {
		t.Fatal("TCP and UDP must use distinct quality objectives")
	}
	q.direct.RTT = 400 * time.Millisecond
	for j := 0; j < 3; j++ {
		sample(now.Add(11 * time.Second))
	}
	if !q.tcpUseRelay {
		t.Fatal("severely degraded LAN TCP did not select relay")
	}
	q.direct.RTT = 60 * time.Millisecond
	for j := 0; j < 3; j++ {
		sample(now.Add(15 * time.Second))
	}
	if !q.tcpUseRelay {
		t.Fatal("TCP hold-down ignored")
	}
	sample(now.Add(22 * time.Second))
	if q.tcpUseRelay {
		t.Fatal("recovered LAN TCP not selected")
	}
}

func TestNativeTCPAndUDPDispatchUseTheirOwnQualityDecision(t *testing.T) {
	m := &peerClient{ctx: context.Background(), c: Config{Network: netip.MustParsePrefix("10.77.0.0/24"), MTU: 1280}}
	l := &overlayLink{ctx: context.Background(), queue: make(chan *overlayPacket, 2), stats: &Stats{}}
	r := &peerRoute{}
	r.link.Store(l)
	r.useRelay.Store(true)
	r.tcpPolicy.Store(true)
	expiry := time.Now().Add(time.Minute)
	r.lease.Store(&expiry)
	m.routes.Store(netip.MustParseAddr("10.77.0.3"), r)
	tcp := ipPacket("10.77.0.2", "10.77.0.3", 100)
	tcp[9] = 6
	udp := ipPacket("10.77.0.2", "10.77.0.3", 100)
	if !m.send(tcp) {
		t.Fatal("healthy LAN TCP incorrectly used UDP relay decision")
	}
	overlayPackets.Put(<-l.queue)
	if m.send(udp) {
		t.Fatal("latency-sensitive UDP ignored relay decision")
	}
	r.tcpUseRelay.Store(true)
	if m.send(tcp) {
		t.Fatal("degraded TCP did not fall back")
	}
	r.tcpUseRelay.Store(false)
	r.lease.Store(nil)
	if m.send(tcp) {
		t.Fatal("TCP policy bypassed authorization")
	}
}

// ICE uses ListenUDP; only the separately negotiated LAN data socket is filtered.
type blockedLANUDPNet struct{ transport.Net }

func (n *blockedLANUDPNet) ListenPacket(string, string) (net.PacketConn, error) {
	return nil, errors.New("test LAN UDP filtered")
}
