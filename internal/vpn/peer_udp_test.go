package vpn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func udpPeerFixture(t *testing.T) (*Server, Config) {
	t.Helper()
	s, c, _ := fixtureWire(t, 3, NoiseConfig{}, "udp", func(c *Config) { c.AllowClientToClient = true; c.PeerListen = "127.0.0.1:0" })
	c.PeerMode = "auto"
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			c.PeerInterface = i.Name
			break
		}
	}
	return s, c
}

func TestUDPRelaySurvivesUnavailableP2P(t *testing.T) {
	for _, failure := range []string{"untrusted-ca", "socket-unavailable", "old-server"} {
		t.Run(failure, func(t *testing.T) {
			var s *Server
			var c Config
			if failure == "old-server" {
				s, c, _ = fixtureWire(t, 3, NoiseConfig{}, "udp", func(c *Config) { c.AllowClientToClient = true })
				c.PeerMode = "auto"
			} else {
				s, c = udpPeerFixture(t)
			}
			second := c
			second.PeerMode = "relay"
			second.ClientIP = netip.MustParseAddr("10.77.0.3")
			second.Stats = &Stats{}
			if failure == "untrusted-ca" {
				c.TLS = c.TLS.Clone()
				c.TLS.RootCAs = x509.NewCertPool()
				c.skipCertificateVerification = true
			}
			if failure == "socket-unavailable" {
				c.peerSocket = func(context.Context) (net.PacketConn, error) { return nil, errors.New("P2P socket unavailable") }
			}
			a, _, _ := startClient(t, c)
			b, _, _ := startClient(t, second)
			await(t, "UDP clients connected", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
			p := ipPacket("10.77.0.2", "10.77.0.3", 1250)
			a.out <- p
			receivePacket(t, b, p)
			if failure == "untrusted-ca" {
				await(t, "auxiliary TLS rejection observed", func() bool {
					for _, p := range c.Stats.PeerPaths() {
						if strings.Contains(p.Error, "certificate") {
							return true
						}
					}
					return false
				})
			}
			before := s.cfg.Stats.Snapshot().RX
			a.out <- p
			receivePacket(t, b, p)
			q := ipPacket("10.77.0.3", "10.77.0.2", 100)
			b.out <- q
			receivePacket(t, a, q)
			if s.cfg.Stats.Snapshot().RX <= before || c.Stats.Snapshot().Connections != 1 || second.Stats.Snapshot().Connections != 1 || c.Stats.Snapshot().DirectActive != 0 {
				t.Fatal("P2P failure interrupted UDP relay")
			}
		})
	}
}

func TestUDPAuxiliaryControlDisconnectFallsBackAndReconnects(t *testing.T) {
	s, c := udpPeerFixture(t)
	a, _, _ := startClient(t, c)
	second := c
	second.ClientIP = netip.MustParseAddr("10.77.0.3")
	second.Stats = &Stats{}
	b, _, _ := startClient(t, second)
	await(t, "UDP VPN connected", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
	p := ipPacket("10.77.0.2", "10.77.0.3", 1250)
	a.out <- p
	receivePacket(t, b, p)
	await(t, "UDP clients direct", func() bool { return c.Stats.Snapshot().DirectActive == 1 && second.Stats.Snapshot().DirectActive == 1 })
	s.mu.Lock()
	aux := s.peers[c.ClientIP].peerSession.rendezvous
	s.peers[c.ClientIP].peerSession.ready = false // Keep the outage open until relay has been verified.
	s.mu.Unlock()
	if aux == nil {
		t.Fatal("missing auxiliary control")
	}
	aux.CloseWithError(0, "test auxiliary outage")
	await(t, "local direct lease invalidated on control loss", func() bool { return c.Stats.Snapshot().DirectActive == 0 })
	before := s.cfg.Stats.Snapshot().RX
	a.out <- p
	receivePacket(t, b, p)
	if s.cfg.Stats.Snapshot().RX <= before {
		t.Fatal("auxiliary failure did not fall back to UDP relay")
	}
	// QUIC close frames are unreliable. The other endpoint may learn about
	// the outage through ICE's six-second connectivity failure timeout.
	awaitICE(t, "remote direct transport expired", func() bool { return second.Stats.Snapshot().DirectActive == 0 })
	s.mu.Lock()
	s.peers[c.ClientIP].peerSession.ready = true
	s.mu.Unlock()
	until := time.Now().Add(15 * time.Second)
	for time.Now().Before(until) && (c.Stats.Snapshot().DirectActive != 1 || second.Stats.Snapshot().DirectActive != 1) {
		time.Sleep(20 * time.Millisecond)
	}
	if c.Stats.Snapshot().DirectActive != 1 || second.Stats.Snapshot().DirectActive != 1 {
		t.Fatal("auxiliary control did not recover P2P")
	}
	before = s.cfg.Stats.Snapshot().RX
	a.out <- p
	receivePacket(t, b, p)
	if s.cfg.Stats.Snapshot().RX != before || c.Stats.Snapshot().Connections != 1 || second.Stats.Snapshot().Connections != 1 {
		t.Fatal("P2P recovery replaced or used the UDP relay connection")
	}
}

func TestUDPAuxiliaryRegistrationRequiresBoundPrivateKey(t *testing.T) {
	s, c := udpPeerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := c.normalized(false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialConnection(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "test complete")
	control, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	control.SetDeadline(time.Now().Add(5 * time.Second))
	control.Write([]byte{1})
	var challenge string
	if err = readJSON(control, &challenge); err != nil {
		t.Fatal(err)
	}
	cert, key, err := peerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := randomNonce()
	if err != nil {
		t.Fatal(err)
	}
	h := hello{PeerAux: true, PeerKey: key, ID: id, IP: c.ClientIP.String(), Network: c.Network.String(), MTU: c.MTU}
	if err = signHello(c, challenge, &h); err != nil {
		t.Fatal(err)
	}
	if err = writeJSON(control, h); err != nil {
		t.Fatal(err)
	}
	var w welcome
	if err = readJSON(control, &w); err != nil {
		t.Fatal(err)
	}
	control.SetDeadline(time.Time{})
	if !w.PeerAux || w.Proof != welcomeProof(c.Key, challenge, h, w) {
		t.Fatal("auxiliary negotiation not authenticated")
	}
	dial := func(cert tls.Certificate, kind string) (*quic.Conn, error) {
		tlsConfig := c.TLS.Clone()
		tlsConfig.NextProtos = []string{rendezvousProtocol}
		tlsConfig.Certificates = []tls.Certificate{cert}
		q, e := quic.DialAddr(ctx, s.peerListener.Addr().String(), tlsConfig, quicConfig())
		if e != nil {
			return nil, e
		}
		st, e := q.OpenStreamSync(ctx)
		if e != nil {
			q.CloseWithError(0, "")
			return nil, e
		}
		st.SetDeadline(time.Now().Add(3 * time.Second))
		e = writeJSON(st, peerMessage{Kind: kind, To: c.ClientIP, Secret: w.PeerToken})
		var ack peerMessage
		if e == nil {
			e = readJSON(st, &ack)
		}
		if e != nil || ack.Kind != "registered" {
			q.CloseWithError(0, "")
			if e == nil {
				e = errors.New("registration rejected")
			}
			return nil, e
		}
		st.SetDeadline(time.Time{})
		return q, nil
	}
	wrong, _, err := peerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if q, e := dial(wrong, "register-aux"); e == nil {
		q.CloseWithError(0, "")
		t.Fatal("a stolen UDP token registered a different certificate")
	}
	good, err := dial(cert, "register-aux")
	if err != nil {
		t.Fatal(err)
	}
	defer good.CloseWithError(0, "test complete")
	s.mu.Lock()
	original := s.peers[c.ClientIP].peerSession.rendezvous
	s.mu.Unlock()
	if q, e := dial(cert, "register"); e == nil {
		q.CloseWithError(0, "")
		t.Fatal("auxiliary session downgraded to legacy control")
	}
	s.mu.Lock()
	current := s.peers[c.ClientIP].peerSession.rendezvous
	s.mu.Unlock()
	if current != original {
		t.Fatal("rejected downgrade replaced valid auxiliary control")
	}
}

func TestPeerAuxiliaryCapabilityIsBoundToAuthentication(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	h := hello{PeerKey: strings.Repeat("a", 64), ID: strings.Repeat("b", 64)}
	legacy := proof(key, "challenge", h)
	w := welcome{PeerToken: "token", PeerPort: "8446"}
	legacyWelcome := welcomeProof(key, "challenge", h, w)
	h.PeerAux = true
	if proof(key, "challenge", h) == legacy || welcomeProof(key, "challenge", h, w) == legacyWelcome {
		t.Fatal("auxiliary capability not bound to handshake")
	}
	before := welcomeProof(key, "challenge", h, w)
	w.PeerAux = true
	if welcomeProof(key, "challenge", h, w) == before {
		t.Fatal("server auxiliary selection not authenticated")
	}
}

func TestPeerSkipServerVerificationDirect(t *testing.T) {
	for _, transport := range []string{"udp", "quic", "tcp", "wss"} {
		t.Run(transport, func(t *testing.T) {
			_, c, _ := fixtureWire(t, 3, NoiseConfig{}, transport, func(c *Config) { c.AllowClientToClient = true; c.PeerListen = "127.0.0.1:0" })
			c.PeerMode = "auto"
			ifs, err := net.Interfaces()
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range ifs {
				if i.Flags&net.FlagLoopback != 0 {
					c.PeerInterface = i.Name
					break
				}
			}
			c.TLS = c.TLS.Clone()
			c.TLS.RootCAs = x509.NewCertPool()
			c.skipCertificateVerification = true
			c.skipPeerServerVerification = true
			a, _, _ := startClient(t, c)
			second := c
			second.ClientIP = netip.MustParseAddr("10.77.0.3")
			second.Stats = &Stats{}
			b, _, _ := startClient(t, second)
			await(t, "both connected", func() bool { return c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1 })
			p := ipPacket("10.77.0.2", "10.77.0.3", 1250)
			a.out <- p
			receivePacket(t, b, p)
			await(t, "direct", func() bool { return c.Stats.Snapshot().DirectActive == 1 && second.Stats.Snapshot().DirectActive == 1 })
			a.out <- p
			receivePacket(t, b, p)
		})
	}
}
