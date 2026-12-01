package vpn

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

// Bind every ICE socket to its physical interface. Selecting a source address
// alone does not bypass an installed VPN default/split-default route.
type icePhysicalNet struct {
	transport.Net
	c    Config
	mu   sync.Mutex
	base *stdnet.Net
	ctx  context.Context
}

func newICEPhysicalNet(c Config, contexts ...context.Context) (transport.Net, error) {
	ctx := context.Background()
	if len(contexts) > 0 {
		ctx = contexts[0]
	}
	b, e := stdnet.NewNet()
	if e != nil {
		return nil, e
	}
	return &icePhysicalNet{Net: b, base: b, c: c, ctx: ctx}, nil
}
func (n *icePhysicalNet) Interfaces() ([]*transport.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.base.UpdateInterfaces(); e != nil {
		return nil, e
	}
	return n.base.Interfaces()
}
func (n *icePhysicalNet) InterfaceByName(name string) (*transport.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.base.InterfaceByName(name)
}
func (n *icePhysicalNet) InterfaceByIndex(i int) (*transport.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.base.InterfaceByIndex(i)
}
func (n *icePhysicalNet) bind(d *net.Dialer, address string) error {
	host, _, _ := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if ip != nil && !ip.IsUnspecified() {
		ifs, e := net.Interfaces()
		if e != nil {
			return e
		}
		for _, i := range ifs {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				v, _, e := net.ParseCIDR(a.String())
				if e == nil && v.Equal(ip) {
					return bindDiagnosticInterface(d, i.Name)
				}
			}
		}
	}
	name, e := physicalPeerInterface(n.c)
	if e != nil {
		return e
	}
	return bindDiagnosticInterface(d, name)
}
func (n *icePhysicalNet) ListenPacket(network, address string) (net.PacketConn, error) {
	d := &net.Dialer{}
	if e := n.bind(d, address); e != nil {
		return nil, e
	}
	c, e := (&net.ListenConfig{Control: d.Control}).ListenPacket(context.Background(), network, address)
	if u, ok := c.(*net.UDPConn); ok {
		u.SetReadBuffer(256 * 1024)
		u.SetWriteBuffer(256 * 1024)
	}
	return c, e
}
func (n *icePhysicalNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	s := ":0"
	if addr != nil {
		s = addr.String()
	}
	c, e := n.ListenPacket(network, s)
	if e != nil {
		return nil, e
	}
	u, ok := c.(*net.UDPConn)
	if !ok {
		c.Close()
		return nil, errors.New("ICE requires a UDP socket")
	}
	return u, nil
}
func (n *icePhysicalNet) ListenTCP(network string, addr *net.TCPAddr) (transport.TCPListener, error) {
	address := ":0"
	if addr != nil {
		address = addr.String()
	}
	d := &net.Dialer{}
	if e := n.bind(d, address); e != nil {
		return nil, e
	}
	l, e := (&net.ListenConfig{Control: d.Control}).Listen(context.Background(), network, address)
	if e != nil {
		return nil, e
	}
	return &iceTCPListener{l.(*net.TCPListener)}, nil
}

type iceTCPListener struct{ *net.TCPListener }

func (l *iceTCPListener) AcceptTCP() (transport.TCPConn, error) { return l.TCPListener.AcceptTCP() }
func (n *icePhysicalNet) Dial(network, address string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	if e := n.bind(d, ""); e != nil {
		return nil, e
	}
	return d.DialContext(n.ctx, network, address)
}
func (n *icePhysicalNet) DialUDP(network string, laddr, raddr *net.UDPAddr) (transport.UDPConn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	if laddr != nil {
		d.LocalAddr = laddr
	}
	local := ""
	if laddr != nil {
		local = laddr.String()
	}
	if e := n.bind(d, local); e != nil {
		return nil, e
	}
	c, e := d.DialContext(n.ctx, network, raddr.String())
	if e != nil {
		return nil, e
	}
	return c.(*net.UDPConn), nil
}
func (n *icePhysicalNet) DialTCP(network string, laddr, raddr *net.TCPAddr) (transport.TCPConn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	if laddr != nil {
		d.LocalAddr = laddr
	}
	local := ""
	if laddr != nil {
		local = laddr.String()
	}
	if e := n.bind(d, local); e != nil {
		return nil, e
	}
	c, e := d.DialContext(n.ctx, network, raddr.String())
	if e != nil {
		return nil, e
	}
	return c.(*net.TCPConn), nil
}
func (n *icePhysicalNet) CreateDialer(d *net.Dialer) transport.Dialer {
	copy := *d
	return &icePhysicalDialer{Dialer: &copy, n: n}
}

type icePhysicalDialer struct {
	*net.Dialer
	n *icePhysicalNet
}

func (d *icePhysicalDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(d.n.ctx, network, address)
}
func (d *icePhysicalDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	copy := *d.Dialer
	if e := d.n.bind(&copy, ""); e != nil {
		return nil, e
	}
	return copy.DialContext(ctx, network, address)
}
