package vpn

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// filterSocket models endpoint-restricted inbound UDP: a peer can receive only
// after it has sent an authenticated punch to that endpoint. Rendezvous remains
// reachable, and a switch can independently blackhole the direct path.
type filterSocket struct {
	net.PacketConn
	rendezvous string
	mu         sync.Mutex
	allowed    map[string]bool
	block      atomic.Bool
	punches    atomic.Int64
}

func (f *filterSocket) WriteTo(b []byte, a net.Addr) (int, error) {
	if bytes.HasPrefix(b, []byte("\x00SGP1")) {
		f.mu.Lock()
		f.allowed[a.String()] = true
		f.mu.Unlock()
		f.punches.Add(1)
	}
	return f.PacketConn.WriteTo(b, a)
}
func (f *filterSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, e := f.PacketConn.ReadFrom(b)
		if e != nil {
			return n, a, e
		}
		if a.String() == f.rendezvous {
			return n, a, nil
		}
		f.mu.Lock()
		ok := f.allowed[a.String()]
		f.mu.Unlock()
		if ok && !f.block.Load() {
			return n, a, nil
		}
	}
}

func TestPeerHolePunchAndRelayFallback(t *testing.T) {
	for _, wire := range []string{"mixed", "udp"} {
		t.Run(wire, func(t *testing.T) {
			s, c, _ := fixtureWire(t, 3, NoiseConfig{}, wire, func(c *Config) { c.AllowClientToClient = true; c.PeerListen = "127.0.0.1:0" })
			if wire == "mixed" {
				c.Transport = "tcp"
				c.Address = s.TCPAddr().String()
			}
			c.PeerMode = "auto"
			c.ICE.Policy = "legacy"
			c.PeerInterface = "lo0"
			var socketA, socketB *filterSocket
			factory := func(dst **filterSocket) func(context.Context) (net.PacketConn, error) {
				return func(ctx context.Context) (net.PacketConn, error) {
					pc, e := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
					if e != nil {
						return nil, e
					}
					f := &filterSocket{PacketConn: pc, rendezvous: s.peerListener.Addr().String(), allowed: map[string]bool{}}
					*dst = f
					return f, nil
				}
			}
			c.peerSocket = factory(&socketA)
			a, _, _ := startClient(t, c)
			second := c
			if wire == "mixed" {
				second.Transport = "wss"
			}
			second.ClientIP = netip.MustParseAddr("10.77.0.3")
			second.Stats = &Stats{}
			second.peerSocket = factory(&socketB)
			b, _, _ := startClient(t, second)
			await(t, "P2P clients connected", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
			p := ipPacket("10.77.0.2", "10.77.0.3", 1250)
			a.out <- p
			receivePacket(t, b, p)
			await(t, "punched direct path established", func() bool { return c.Stats.Snapshot().DirectActive == 1 && second.Stats.Snapshot().DirectActive == 1 })
			if socketA.punches.Load() == 0 || socketB.punches.Load() == 0 {
				t.Fatal("direct path did not punch both UDP filters")
			}
			before := s.cfg.Stats.Snapshot().RX
			a.out <- p
			receivePacket(t, b, p)
			if s.cfg.Stats.Snapshot().RX != before {
				t.Fatal("direct business packet crossed server")
			}
			// A blackhole must not tear down the independent TCP/WSS VPN connection.
			socketA.block.Store(true)
			socketB.block.Store(true)
			until := time.Now().Add(15 * time.Second)
			for time.Now().Before(until) && c.Stats.Snapshot().DirectActive != 0 {
				time.Sleep(20 * time.Millisecond)
			}
			if c.Stats.Snapshot().DirectActive != 0 {
				t.Fatal("blackholed direct path did not expire")
			}
			a.out <- p
			receivePacket(t, b, p)
			if c.Stats.Snapshot().Connections != 1 || second.Stats.Snapshot().Connections != 1 {
				t.Fatal("P2P failure reconnected main VPN")
			}
			if s.cfg.Stats.Snapshot().RX <= before {
				t.Fatal("fallback did not use server")
			}

		})
	}
}

func TestPeerRelayCompatibilityAndVerifiedControl(t *testing.T) {
	s, c, _ := fixtureWire(t, 3, NoiseConfig{}, "quic", func(c *Config) { c.AllowClientToClient = true; c.Logf = t.Logf })
	c.Logf = t.Logf
	c.PeerMode = "auto" // A server without the capability must keep legacy proofs.
	a, _, _ := startClient(t, c)
	second := c
	second.ClientIP = netip.MustParseAddr("10.77.0.3")
	second.Stats = &Stats{}
	b, _, _ := startClient(t, second)
	await(t, "legacy relay connected", func() bool {
		return len(s.Clients()) == 2 && c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1
	})
	p := ipPacket("10.77.0.2", "10.77.0.3", 100)
	a.out <- p
	receivePacket(t, b, p)
	if c.Stats.Snapshot().DirectActive != 0 {
		t.Fatal("legacy server unexpectedly enabled direct traffic")
	}
	bad := c
	bad.skipCertificateVerification = true
	if ValidateConfig(bad, false) == nil {
		t.Fatal("P2P accepted an unverified control server")
	}
	bad = c
	bad.Transport = "udp"
	bad.skipCertificateVerification = true // Only the primary transport's flag.
	if err := ValidateConfig(bad, false); err != nil {
		t.Fatal("UDP P2P must use its own verified control channel:", err)
	}
}

func TestPeerRejectsUnknownCertificateAndExpiredGrant(t *testing.T) {
	_, c, _ := fixtureWire(t, 2, NoiseConfig{}, "quic")
	c.PeerInterface = "lo0"
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback != 0 {
			c.PeerInterface = i.Name
			break
		}
	}
	cert, _, e := peerCertificate()
	if e != nil {
		t.Fatal(e)
	}
	m, e := newPeerClient(context.Background(), c, c.ClientIP, cert, func(peerMessage) error { return nil }, func([]byte) { t.Error("unauthorized packet delivered") })
	if e != nil {
		t.Fatal(e)
	}
	defer m.close()
	_, key, _ := peerCertificate()
	msg := peerMessage{Kind: "grant", To: m.ip, Peer: peerDescriptor{IP: netip.MustParseAddr("10.77.0.3"), Session: string(bytes.Repeat([]byte("a"), 64)), Key: key, Candidates: []string{"127.0.0.1:12345"}}, Secret: string(bytes.Repeat([]byte("b"), 64)), LeaseMS: -1}
	if m.handle(msg) == nil {
		t.Fatal("expired grant accepted")
	}
	unknown, _, _ := peerCertificate()
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{unknown}, InsecureSkipVerify: true, NextProtos: []string{peerProtocol}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", portOf(m.listener.Addr().String()))
	conn, e := quic.DialAddr(ctx, addr, tlsConfig, quicConfig())
	if e == nil {
		defer conn.CloseWithError(0, "")
		select {
		case <-conn.Context().Done():
		case <-ctx.Done():
			t.Fatal("unknown peer certificate was not rejected")
		}
	}
	if errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("authentication rejection timed out")
	}
}
func portOf(a string) string { _, p, _ := net.SplitHostPort(a); return p }

func TestPeerConcurrentCandidatesNominateOnePath(t *testing.T) {
	_, cfg, _ := fixtureWire(t, 2, NoiseConfig{}, "quic")
	for _, name := range []string{"lo0", "lo"} {
		if _, e := net.InterfaceByName(name); e == nil {
			cfg.PeerInterface = name
			break
		}
	}
	makePeer := func(ip string) (*peerClient, <-chan []byte, string) {
		cert, key, e := peerCertificate()
		if e != nil {
			t.Fatal(e)
		}
		received := make(chan []byte, 4)
		m, e := newPeerClient(context.Background(), cfg, netip.MustParseAddr(ip), cert, func(peerMessage) error { return nil }, func(p []byte) { received <- append([]byte(nil), p...) })
		if e != nil {
			t.Fatal(e)
		}
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.accept() }()
		t.Cleanup(m.close)
		return m, received, key
	}
	a, _, aKey := makePeer("10.77.0.2")
	b, received, bKey := makePeer("10.77.0.3")
	grant := func(to *peerClient, remote *peerClient, key string) {
		d := peerDescriptor{IP: remote.ip, Key: key, Session: string(bytes.Repeat([]byte("a"), 64)), Candidates: []string{net.JoinHostPort("127.0.0.1", portOf(remote.listener.Addr().String()))}}
		if e := to.handle(peerMessage{Kind: "grant", To: to.ip, Peer: d, Secret: string(bytes.Repeat([]byte("b"), 64)), LeaseMS: peerLease.Milliseconds()}); e != nil {
			t.Fatal(e)
		}
	}
	grant(a, b, bKey)
	grant(b, a, aKey)
	a.mu.Lock()
	descriptor := a.peers[b.ip].d
	a.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() { defer workers.Done(); a.dial(ctx, descriptor, descriptor.Candidates[0]) }()
	}
	t.Cleanup(func() { cancel(); a.cancel(); b.cancel(); workers.Wait() })
	await(t, "one nominated connection", func() bool { return cfg.Stats.Snapshot().DirectActive == 2 })
	p := ipPacket(a.ip.String(), b.ip.String(), 1250)
	if !a.send(p) {
		t.Fatal("nominated path unavailable")
	}
	select {
	case got := <-received:
		if !bytes.Equal(p, got) {
			t.Fatal("packet changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nominated path lost traffic")
	}
	// The peer's valid transport identity does not authorize other inner IPs.
	before := cfg.Stats.Snapshot().Drops
	a.mu.Lock()
	link := a.peers[b.ip].link
	a.mu.Unlock()
	forged := ipPacket("10.77.0.99", b.ip.String(), 100)
	if e := fragments(forged, 999, link.conn.SendDatagram); e != nil {
		t.Fatal(e)
	}
	await(t, "forged direct source rejected", func() bool { return cfg.Stats.Snapshot().Drops > before })
	b.mu.Lock()
	descriptor = b.peers[a.ip].d
	secret := b.peers[a.ip].secret
	b.mu.Unlock()
	if e := b.handle(peerMessage{Kind: "grant", To: b.ip, Peer: descriptor, Secret: secret, LeaseMS: 1}); e != nil {
		t.Fatal(e)
	}
	time.Sleep(2 * time.Millisecond)
	if b.send(ipPacket(b.ip.String(), a.ip.String(), 100)) {
		t.Fatal("expired lease still selected direct path")
	}
}
