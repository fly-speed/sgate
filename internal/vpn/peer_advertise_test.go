package vpn

import (
	"net"
	"strings"
	"testing"
)

func TestPeerAdvertiseValidation(t *testing.T) {
	for _, address := range []string{"", "p2p.example.com:9446", "203.0.113.1:65535", "localhost:1"} {
		if err := ValidatePeerAdvertise(address); err != nil {
			t.Errorf("%q: %v", address, err)
		}
	}
	for _, address := range []string{"0.0.0.0:8446", ":8446", "[::1]:8446", "example.com:0", "example.com:+1", "example.com:65536", "quic://example.com:8446", "invalid..name:8446", "999.3.2.1:123", "224.0.0.1:8446"} {
		if ValidatePeerAdvertise(address) == nil {
			t.Errorf("accepted %q", address)
		}
	}
	if err := ValidateConfig(Config{PeerAdvertise: "example.com:8446"}, true); err == nil {
		t.Fatal("advertise without listener")
	}
}

func TestPeerAdvertiseProof(t *testing.T) {
	key := []byte("test")
	h := hello{PeerKey: "key"}
	legacy := proof(key, "challenge", h)
	h.PeerHost = true
	if legacy == proof(key, "challenge", h) {
		t.Fatal("unsigned capability")
	}
	w := welcome{PeerHost: "p2p.example.com", PeerPort: "9446"}
	mac := welcomeProof(key, "challenge", h, w)
	w.PeerHost = "other.example.com"
	if mac == welcomeProof(key, "challenge", h, w) {
		t.Fatal("unsigned host")
	}
	w.PeerHost = "p2p.example.com"
	w.PeerPort = "8446"
	if mac == welcomeProof(key, "challenge", h, w) {
		t.Fatal("unsigned port")
	}
}

func TestPeerAdvertiseForwarding(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	_, port, _ := net.SplitHostPort(relay.LocalAddr().String())
	s, c, _ := fixtureWire(t, 2, NoiseConfig{}, "quic", func(c *Config) {
		c.AllowClientToClient = true
		c.PeerListen = "127.0.0.1:0"
		c.PeerAdvertise = "localhost:" + port
	})
	target := s.peerListener.Addr().(*net.UDPAddr)
	go func() {
		var client *net.UDPAddr
		buf := make([]byte, 65535)
		for {
			n, src, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dst := target
			if src.AddrPort() == target.AddrPort() {
				dst = client
			} else {
				client = src
			}
			if dst != nil {
				if _, err := relay.WriteToUDP(buf[:n], dst); err != nil {
					return
				}
			}
		}
	}()
	checkSTUNBinding(t, s.cfg.PeerAdvertise, relay.LocalAddr().(*net.UDPAddr))
	c.PeerAdvertise = ""
	c.PeerListen = ""
	c.PeerMode = "auto"
	startClient(t, c)
	await(t, "authenticated rendezvous through forwarded UDP port", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		p := s.peers[c.ClientIP]
		return p != nil && p.peerSession != nil && p.peerSession.rendezvous != nil && p.peerSession.rendezvous.RemoteAddr().String() == relay.LocalAddr().String()
	})
}

func TestPeerAdvertiseNegotiation(t *testing.T) {
	s, _, _ := fixtureWire(t, 2, NoiseConfig{}, "quic", func(c *Config) {
		c.PeerListen = "127.0.0.1:0"
		c.PeerAdvertise = "p2p.example.com:9446"
	})
	for _, support := range []bool{true, false} {
		var w welcome
		if err := s.preparePeerSession(&peer{}, hello{PeerHost: support, PeerKey: strings.Repeat("a", 64)}, &w); err != nil {
			t.Fatal(err)
		}
		want := ""
		if support {
			want = "p2p.example.com"
		}
		if w.PeerPort != "9446" || w.PeerHost != want {
			t.Errorf("support=%t: got %q port %q", support, w.PeerHost, w.PeerPort)
		}
	}
}
