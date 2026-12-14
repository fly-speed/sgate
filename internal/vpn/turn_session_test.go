package vpn

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/pion/turn/v5"
)

func TestSessionTURNAuthorization(t *testing.T) {
	cfg := &TURNConfig{PublicIP: netip.MustParseAddr("192.0.2.1"), Realm: "vpn"}
	s := Server{turn: &turnService{}, cfg: Config{TURN: cfg}}
	allowed := false
	check := func() bool { return allowed }
	if s.issueTURN(check) != nil {
		t.Fatal("issued without permission")
	}
	allowed = true
	cfg.keys = map[string][]byte{"user": {1}}
	if s.issueTURN(check) != nil {
		t.Fatal("issued in static account mode")
	}
	cfg.keys = nil
	a, b := s.issueTURN(check), s.issueTURN(check)
	if a == nil || b == nil || a.Username == b.Username || a.Password == b.Password {
		t.Fatal("missing or reused ephemeral credentials")
	}
	key, ok := s.turn.sessionKey(a.Username)
	if !ok || !bytes.Equal(key, turn.GenerateAuthKey(a.Username, cfg.Realm, a.Password)) {
		t.Fatal("bad key")
	}
	allowed = false
	if _, ok = s.turn.sessionKey(a.Username); ok {
		t.Fatal("revoked session still authorized")
	}
}

func TestSessionTURNOfferScope(t *testing.T) {
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8446}
	offer := turnOffer{UDP: 8449, TCP: 8449, TLS: 8450, Username: strings.Repeat("a", 64), Password: strings.Repeat("b", 64)}
	c := Config{Network: netip.MustParsePrefix("10.77.0.0/16"), skipPeerServerVerification: true}
	for _, addr := range []string{"10.77.1.1", "127.0.0.1", "192.0.2.2", "192.168.1.1"} {
		offer.IP = netip.MustParseAddr(addr)
		if offer.validFor(c, remote) {
			t.Fatal("accepted redirect to", addr)
		}
	}
	offer.IP = netip.MustParseAddr("192.0.2.1")
	if !offer.validFor(c, remote) {
		t.Fatal("rejected original host")
	}
}
