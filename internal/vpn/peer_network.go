package vpn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type clientMobility struct {
	changed    atomic.Bool
	recovering atomic.Bool
	lastIP     atomic.Pointer[netip.Addr]
	wake       chan struct{}
}

type physicalRoute struct {
	Interface string
	Gateway   string
	Metric    uint32
}
type peerNetworkState struct{ Interface, Signature string }

// This watcher belongs to the process, rather than a particular transport, so
// network changes are detected during reconnect backoff and in relay-only mode.
func watchClientNetwork(ctx context.Context, c Config, changed func()) {
	current, _ := peerNetworkSnapshot(c)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	pending := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next, e := peerNetworkSnapshot(c)
			if e != nil {
				continue
			}
			if current.Signature == "" {
				current = next
				continue
			}
			if next.Signature == current.Signature {
				pending = ""
				continue
			}
			if pending != next.Signature {
				pending = next.Signature
				continue
			}
			current = next
			pending = ""
			changed()
		}
	}
}

func peerNetworkSnapshot(c Config) (peerNetworkState, error) {
	if c.peerNetwork != nil {
		return c.peerNetwork()
	}
	name, err := choosePeerInterface(c)
	if err != nil {
		return peerNetworkState{}, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return peerNetworkState{}, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return peerNetworkState{}, err
	}
	values := []string{name}
	for _, a := range addrs {
		values = append(values, a.String())
	}
	if r, e := defaultPhysicalRoute(); e == nil && iface.Flags&net.FlagLoopback == 0 {
		values = append(values, r.Interface, r.Gateway)
	}
	sort.Strings(values)
	hash := sha256.Sum256([]byte(strings.Join(values, "|")))
	return peerNetworkState{Interface: name, Signature: hex.EncodeToString(hash[:])}, nil
}
func choosePeerInterface(c Config) (string, error) {
	host, _, _ := net.SplitHostPort(c.Address)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		ifs, e := net.Interfaces()
		if e != nil {
			return "", e
		}
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback != 0 && i.Flags&net.FlagUp != 0 {
				return i.Name, nil
			}
		}
	}
	if c.PeerInterface != "" && !interfaceUnsafe(c.PeerInterface) {
		if i, e := net.InterfaceByName(c.PeerInterface); e == nil && i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0 {
			a, _ := i.Addrs()
			for _, address := range a {
				ip, _, err := net.ParseCIDR(address.String())
				if err == nil && ip.To4() != nil && !ip.IsLinkLocalUnicast() {
					return i.Name, nil
				}
			}
		}
	}
	if r, e := defaultPhysicalRoute(); e == nil {
		return r.Interface, nil
	}
	return "", errors.New("no usable physical network interface")
}

type peerEndpoint struct {
	ctx       context.Context
	cancel    context.CancelFunc
	transport *quic.Transport
	listener  *quic.Listener
	socket    net.PacketConn
	state     peerNetworkState
}

func (e *peerEndpoint) close() { e.cancel(); e.listener.Close(); e.transport.Close(); e.socket.Close() }
func (m *peerClient) watchNetwork() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var pending string
	var stable int
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			state, err := peerNetworkSnapshot(m.c)
			if err != nil {
				continue
			}
			current := m.endpoint.Load()
			if current != nil && state.Signature == current.state.Signature {
				pending = ""
				stable = 0
				continue
			}
			if pending != state.Signature {
				pending = state.Signature
				stable = 1
				continue
			}
			stable++
			if stable < 2 {
				continue
			}
			if m.onNetworkChange != nil {
				m.c.Stats.networkChanges.Add(1)
				m.onNetworkChange()
				return
			}
			if m.rebindNetwork(state) != nil {
				continue
			}
			pending = ""
			stable = 0
		}
	}
}

// Rebuild only the outer sockets/ICE generation. The TUN and virtual IP remain
// owned by RunClient. A primary transport that cannot migrate reconnects itself.
func (m *peerClient) rebindNetwork(state peerNetworkState) error {
	c := m.c
	c.PeerInterface = state.Interface
	next, err := m.makeEndpoint(c, state)
	if err != nil {
		return err
	}
	m.mu.Lock()
	for _, p := range m.peers {
		if p.ice != nil {
			p.ice.cancel()
			p.ice = nil
		}
		p.attempted = time.Time{}
		p.requested = time.Time{}
		if p.link != nil {
			p.link.conn.CloseWithError(0, "physical network changed")
		}
	}
	m.mu.Unlock()
	old := m.endpoint.Swap(next)
	m.startEndpoint(next)
	if old != nil {
		old.close()
	}
	m.c.Stats.networkChanges.Add(1)
	return nil
}
func (m *peerClient) makeEndpoint(c Config, state peerNetworkState) (*peerEndpoint, error) {
	var socket net.PacketConn
	var err error
	if c.peerSocket != nil {
		socket, err = c.peerSocket(m.ctx)
	} else {
		d := &net.Dialer{}
		if err = bindDiagnosticInterface(d, state.Interface); err != nil {
			return nil, err
		}
		socket, err = (&net.ListenConfig{Control: d.Control}).ListenPacket(m.ctx, "udp4", "0.0.0.0:0")
	}
	if err != nil {
		return nil, err
	}
	t := m.peerTLSConfig()
	transport := &quic.Transport{Conn: socket}
	listener, err := transport.Listen(t, peerQUICConfig())
	if err != nil {
		transport.Close()
		socket.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(m.ctx)
	return &peerEndpoint{ctx: ctx, cancel: cancel, transport: transport, listener: listener, socket: socket, state: state}, nil
}
func (m *peerClient) startEndpoint(e *peerEndpoint) {
	m.wg.Add(2)
	go func() { defer m.wg.Done(); m.acceptEndpoint(e) }()
	go func() { defer m.wg.Done(); m.punchEndpoint(e) }()
}
