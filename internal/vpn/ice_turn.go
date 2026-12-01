package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// Pion's proxy hook also supplies the TLS connection. Keep normal certificate
// verification and bind the underlying socket before any TURN traffic is sent.
type iceTURNProxy struct {
	ctx       context.Context
	network   transport.Net
	endpoints map[string]*tls.Config
}

func newICETURNProxy(n transport.Net, c ICEConfig, ctx context.Context) (*iceTURNProxy, error) {
	p := &iceTURNProxy{network: n, ctx: ctx, endpoints: map[string]*tls.Config{}}
	for _, s := range c.Servers {
		for _, raw := range s.URLs {
			u, e := stun.ParseURI(raw)
			if e != nil {
				return nil, e
			}
			if u.Proto != stun.ProtoTypeTCP || (u.Scheme != stun.SchemeTypeTURN && u.Scheme != stun.SchemeTypeTURNS) {
				continue
			}
			addr := net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
			var t *tls.Config
			if u.Scheme == stun.SchemeTypeTURNS {
				t = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Host, RootCAs: s.roots}
			}
			if old, ok := p.endpoints[addr]; ok && (old == nil) != (t == nil) {
				return nil, errors.New("TURN TCP and TLS must use distinct endpoints")
			}
			p.endpoints[addr] = t
		}
	}
	return p, nil
}
func (p *iceTURNProxy) Dial(network, address string) (net.Conn, error) {
	t, ok := p.endpoints[address]
	if !ok {
		return nil, errors.New("unknown TURN TCP endpoint")
	}
	network = strings.Replace(network, "udp", "tcp", 1)
	c, e := p.network.Dial(network, address)
	if e != nil {
		return nil, e
	}
	if t == nil {
		return c, nil
	}
	secured := tls.Client(c, t.Clone())
	ctx, cancel := context.WithTimeout(p.ctx, 8*time.Second)
	defer cancel()
	if e = secured.HandshakeContext(ctx); e != nil {
		c.Close()
		return nil, e
	}
	return secured, nil
}
