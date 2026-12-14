package vpn

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/pion/turn/v5"
)

// These fields exist only on the authenticated rendezvous stream. They are
// never relayed as peer signals or included in the VPN configuration.
type peerRegistration struct {
	peerMessage
	WantTURN bool       `json:"want_turn,omitempty"`
	TURN     *turnOffer `json:"turn,omitempty"`
}

type turnOffer struct {
	IP       netip.Addr `json:"ip"`
	UDP      uint16     `json:"udp,omitempty"`
	TCP      uint16     `json:"tcp,omitempty"`
	TLS      uint16     `json:"tls,omitempty"`
	Username string     `json:"username"`
	Password string     `json:"password"`
}

// An unverified discovery endpoint must never redirect the client to another
// host. Even verified endpoints cannot redirect to a different private host.
func (o *turnOffer) validFor(c Config, remote net.Addr) bool {
	addr, ok := remote.(*net.UDPAddr)
	ip := o.IP.Unmap()
	if !ok || !ip.IsValid() || ip.Zone() != "" || c.Network.Contains(ip) || len(o.Username) != 64 || len(o.Password) != 64 {
		return false
	}
	if (o.UDP == 0 && o.TCP == 0 && o.TLS == 0) || (o.TCP != 0 && o.TCP == o.TLS) {
		return false
	}
	if ip == addr.AddrPort().Addr().Unmap() {
		return true
	}
	return !c.skipPeerServerVerification && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

type turnSessionKey struct {
	key     []byte
	allowed func() bool
}

func (s *Server) issueTURN(allowed func() bool) *turnOffer {
	if s.turn == nil || len(s.cfg.TURN.keys) != 0 || !allowed() {
		return nil
	}
	username, err := randomNonce()
	if err != nil {
		return nil
	}
	password, err := randomNonce()
	if err != nil {
		return nil
	}
	offer := &turnOffer{IP: s.cfg.TURN.PublicIP, Username: username, Password: password}
	if s.turn.udp != nil {
		offer.UDP = uint16(s.turn.udp.LocalAddr().(*net.UDPAddr).Port)
	}
	if s.turn.tcp != nil {
		offer.TCP = uint16(s.turn.tcp.Addr().(*net.TCPAddr).Port)
	}
	if s.turn.tls != nil {
		offer.TLS = uint16(s.turn.tls.Addr().(*net.TCPAddr).Port)
	}
	s.turn.sessions.Store(username, turnSessionKey{turn.GenerateAuthKey(username, s.cfg.TURN.Realm, password), allowed})
	return offer
}

func (t *turnService) sessionKey(name string) ([]byte, bool) {
	v, ok := t.sessions.Load(name)
	if !ok {
		return nil, false
	}
	k := v.(turnSessionKey)
	if !k.allowed() {
		return nil, false
	}
	return k.key, true
}

func (m *peerClient) sessionICE() ICEConfig {
	cfg := m.c.ICE
	if offer := m.turnOffer.Load(); offer != nil && len(cfg.Servers) == 0 {
		server := ICEServer{Username: offer.Username, Credential: offer.Password, roots: m.c.TLS.RootCAs}
		add := func(port uint16, scheme, transport string) {
			if port != 0 {
				server.URLs = append(server.URLs, scheme+":"+net.JoinHostPort(offer.IP.String(), strconv.Itoa(int(port)))+"?transport="+transport)
			}
		}
		add(offer.UDP, "turn", "udp")
		add(offer.TCP, "turn", "tcp")
		add(offer.TLS, "turns", "tcp")
		cfg.Servers = []ICEServer{server}
	}
	return cfg
}
