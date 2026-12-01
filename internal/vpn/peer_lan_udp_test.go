package vpn

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
)

type cutPeerPacketSocket struct {
	net.PacketConn
	cut *atomic.Bool
}

func (c *cutPeerPacketSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, e := c.PacketConn.ReadFrom(b)
		if e != nil || !c.cut.Load() {
			return n, a, e
		}
	}
}
func (c *cutPeerPacketSocket) WriteTo(b []byte, a net.Addr) (int, error) {
	if c.cut.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, a)
}

func peerDTLSPair(t *testing.T, kind string, cut *atomic.Bool) (*dtls.Conn, *dtls.Conn) {
	t.Helper()
	a, ak, e := peerCertificate()
	if e != nil {
		t.Fatal(e)
	}
	b, bk, e := peerCertificate()
	if e != nil {
		t.Fatal(e)
	}
	clientPin, serverPin := bk, ak
	if kind == "bad-server" {
		clientPin = ak
	}
	if kind == "bad-client" {
		serverPin = bk
	}
	x, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	y, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { x.Close(); y.Close() })
	var clientSocket net.PacketConn = x
	if cut != nil {
		clientSocket = &cutPeerPacketSocket{x, cut}
	}
	opts := []dtls.ClientOption{}
	for _, o := range peerDataDTLS(a, clientPin) {
		opts = append(opts, o)
	}
	client, e := dtls.ClientWithOptions(clientSocket, y.LocalAddr(), opts...)
	if e != nil {
		t.Fatal(e)
	}
	serverOpts := []dtls.ServerOption{dtls.WithClientAuth(dtls.RequireAnyClientCert)}
	for _, o := range peerDataDTLS(b, serverPin) {
		serverOpts = append(serverOpts, o)
	}
	server, e := dtls.ServerWithOptions(y, x.LocalAddr(), serverOpts...)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	ce := client.HandshakeContext(ctx)
	se := <-done
	if kind == "valid" && (ce != nil || se != nil) {
		t.Fatal(ce, se)
	}
	if kind != "valid" && ce == nil && se == nil {
		t.Fatal("untrusted DTLS peer identity accepted")
	}
	return client, server
}
func TestPeerDataDTLSPinsBothIdentities(t *testing.T) {
	for _, kind := range []string{"valid", "bad-server", "bad-client"} {
		t.Run(kind, func(t *testing.T) { peerDTLSPair(t, kind, nil) })
	}
}

type peerDeadlineObserver struct {
	net.Conn
	writes int
}

func (c *peerDeadlineObserver) SetWriteDeadline(t time.Time) error {
	c.writes++
	return c.Conn.SetWriteDeadline(t)
}

func TestHybridUDPSendDoesNotChangeTCPDeadline(t *testing.T) {
	a, b := peerDTLSPair(t, "valid", nil)
	pipe := peerDatagramPipe(a)
	other := &peerDeadlineObserver{Conn: a}
	// In a hybrid pipe raw is the independent TCP payload socket.
	pipe.raw = other
	packet := ipPacket("10.77.0.2", "10.77.0.3", 40)
	if err := pipe.sendUDPIPs([][]byte{packet}); err != nil {
		t.Fatal(err)
	}
	if other.writes != 0 {
		t.Fatal("UDP ACK sender modified the TCP writer deadline")
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1502]byte
	n, err := b.Read(buf[:])
	if err != nil || !bytes.Equal(buf[:n], append([]byte{2, 0}, packet...)) {
		t.Fatal("UDP record delivery failed", n, err)
	}
}

func TestLANDTLSSenderDeliversOrderedBatchAndCancels(t *testing.T) {
	a, b := peerDTLSPair(t, "valid", nil)
	left := peerDatagramPipe(a)
	x, y := net.Pipe()
	c := newRecordConnection(x)
	t.Cleanup(func() { y.Close(); c.CloseWithError(0, "test stopped") })
	stats := &Stats{}
	l := newOverlayTransportLink(c, c.control, stats)
	l.direct, l.packetPipe = true, left
	l.tcpQueue = make(chan *overlayPacket, 16)
	var packets [][]byte
	for i := range 8 {
		p := tcpSYN(nil, false, 0x18, bytes.Repeat([]byte{byte(i)}, 1240))
		packets = append(packets, p)
		if !l.send(p) {
			t.Fatal("TCP batch admission failed")
		}
	}
	done := make(chan struct{})
	go func() { l.sendTCPPackets(); close(done) }()
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, want := range packets {
		var buf [1502]byte
		n, err := b.Read(buf[:])
		if err != nil || n < 2 || !bytes.Equal(buf[2:n], want) {
			t.Fatal("ordered encrypted batch delivery failed", n, err)
		}
	}
	await(t, "UDP batch accounting", func() bool { return stats.Snapshot().DirectTX == 8*1280 })
	if left.udpTxPackets.Load() != 8 || left.udpTxBatches.Load() == 0 {
		t.Fatal("UDP submission accounting lost records")
	}
	c.CloseWithError(0, "test canceled")
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wireless batch sender did not stop")
	}
}
func TestLANUDPDataPortBlackHoleCancelsOnlyDataGeneration(t *testing.T) {
	var cut atomic.Bool
	a, b := peerDTLSPair(t, "valid", &cut)
	left, right := peerDatagramPipe(a), peerDatagramPipe(b)
	t.Cleanup(func() { left.CloseWithError(0, "test"); right.CloseWithError(0, "test") })
	received := make(chan []byte, 1)
	done := make(chan error, 2)
	// An independent live parent models the still-healthy QUIC control socket.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { done <- left.setPacketHandler(ctx, func([][]byte) error { return nil }) }()
	go func() {
		done <- right.setPacketHandler(ctx, func(p [][]byte) error { received <- bytes.Clone(p[0]); return nil })
	}()
	packet := ipPacket("10.77.0.2", "10.77.0.3", 1280)
	if e := left.sendIPs([][]byte{packet}); e != nil {
		t.Fatal(e)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got[2:], packet) {
			t.Fatal("corrupt full-MTU UDP data")
		}
	case <-time.After(time.Second):
		t.Fatal("missing UDP delivery")
	}
	cut.Store(true)
	select {
	case <-left.Context().Done():
	case <-time.After(8 * time.Second):
		t.Fatal("blocked UDP data port remained active")
	}
	if ctx.Err() != nil {
		t.Fatal("data failure canceled independent parent control")
	}
	right.CloseWithError(0, "test completed")
	for range 2 {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("UDP data worker leaked")
		}
	}
}

type cutLANUDPNet struct {
	transport.Net
	cut *atomic.Bool
}

func (n *cutLANUDPNet) ListenPacket(network, address string) (net.PacketConn, error) {
	c, e := n.Net.ListenPacket(network, address)
	if e != nil {
		return nil, e
	}
	return &cutPeerPacketSocket{c, n.cut}, nil
}
func TestLANUDPPortFailureFallsBackWithoutPrimaryReconnect(t *testing.T) {
	s, c := udpPeerFixture(t)
	c.peerLANTest = true
	c.peerLANUDPTest = true
	second := c
	second.ClientIP = netip.MustParseAddr("10.77.0.3")
	second.Stats = &Stats{}
	physical, e := newICEPhysicalNet(second)
	if e != nil {
		t.Fatal(e)
	}
	var cut atomic.Bool
	second.iceNet = &cutLANUDPNet{physical, &cut}
	a, _, _ := startClient(t, c)
	b, _, _ := startClient(t, second)
	awaitICE(t, "primary active", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
	packet := ipPacket("10.77.0.2", "10.77.0.3", 1250)
	a.out <- packet
	receivePacket(t, b, packet)
	awaitICE(t, "LAN UDP active", func() bool {
		for _, p := range c.Stats.PeerPaths() {
			if p.DataTransport == "dtls-udp" {
				return true
			}
		}
		return false
	})
	cut.Store(true)
	awaitICE(t, "failed UDP data generation withdrawn", func() bool { return c.Stats.Snapshot().DirectActive == 0 && second.Stats.Snapshot().DirectActive == 0 })
	before := s.cfg.Stats.Snapshot().RX
	a.out <- packet
	receivePacket(t, b, packet)
	if s.cfg.Stats.Snapshot().RX <= before {
		t.Fatal("UDP data failure did not restore primary relay")
	}
	if c.Stats.Snapshot().Connections != 1 || second.Stats.Snapshot().Connections != 1 {
		t.Fatal("data failure rebuilt primary VPN")
	}
}

func TestLANEndpointAllowsAuthenticatedSameInterfaceRenomination(t *testing.T) {
	i := &iceSession{}
	for _, address := range []string{"127.0.0.2", "198.51.100.7"} {
		candidate, e := ice.NewCandidateHost(&ice.CandidateHostConfig{Network: "udp", Address: address, Port: 10001, Component: 1})
		if e != nil {
			t.Fatal(e)
		}
		i.rememberLANCandidate(candidate)
	}
	i.selected.Store(&icePathInfo{HostPair: true, Local: "127.0.0.1:10000", Remote: "127.0.0.1:10001"})
	m := &peerClient{c: Config{peerLANTest: true}}
	local := netip.MustParseAddr("127.0.0.1")
	for _, tc := range []struct {
		address string
		allowed bool
	}{{"127.0.0.1:20000", true}, {"127.0.0.2:20000", true}, {"127.0.0.3:20000", false}, {"198.51.100.7:20000", false}, {"127.0.0.2:0", false}} {
		if got := m.validLANEndpoint(i, local, netip.MustParseAddrPort(tc.address)); got != tc.allowed {
			t.Fatalf("endpoint %s allowed=%v", tc.address, got)
		}
	}
	for _, kind := range []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypePeerReflexive} {
		if !lanCandidateType(kind) {
			t.Fatal("local candidate excluded", kind)
		}
	}
	for _, kind := range []ice.CandidateType{ice.CandidateTypeServerReflexive, ice.CandidateTypeRelay} {
		if lanCandidateType(kind) {
			t.Fatal("NAT or TURN candidate offered as local", kind)
		}
	}
}

func TestLANSourceFollowsAuthenticatedOfferAddressFamily(t *testing.T) {
	i := &iceSession{}
	i.selected.Store(&icePathInfo{HostPair: true, Local: "[::1]:10000", Remote: "[::1]:10001"})
	i.lanLocalIPs.Store(netip.MustParseAddr("127.0.0.1"), struct{}{})
	i.rememberLANRemoteIP(netip.MustParseAddr("127.0.0.2"))
	m := &peerClient{c: Config{peerLANTest: true, peerLANUDPTest: true, MTU: 1280}}
	endpoint := netip.MustParseAddrPort("127.0.0.2:20000")
	source, ok := m.lanSourceForPeer(i, endpoint, 1376)
	if !ok || source != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("offer family not honored", source, ok)
	}
	if _, ok = m.lanSourceForPeer(i, endpoint, 1<<20); ok {
		t.Fatal("unsupported physical MTU admitted")
	}
	for _, addresses := range [][]string{{"0.0.0.0"}, {"239.0.0.1"}, make([]string, 65)} {
		if m.rememberLANAddresses(i, addresses) {
			t.Fatal("invalid address declaration accepted")
		}
	}
}
