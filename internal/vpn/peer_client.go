package vpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type directPeer struct {
	remoteICE uint64
	route     *peerRoute
	quality   peerQuality
	ice       *iceSession
	d         peerDescriptor
	secret    string
	expires   time.Time
	requested time.Time
	attempted time.Time
	lastUsed  time.Time
	lastError string
	dialing   bool
	link      *overlayLink
}
type peerClient struct {
	iceSerial       atomic.Uint64
	routes          sync.Map
	endpoint        atomic.Pointer[peerEndpoint]
	onNetworkChange func()
	relaySend       func([]byte)
	probeSequence   atomic.Uint64
	turnOffer       atomic.Pointer[turnOffer]
	iceEnabled      bool
	iceSTUN         string
	iceMu           sync.Mutex
	outgoing        chan peerMessage
	incoming        chan peerMessage
	ctx             context.Context
	cancel          context.CancelFunc
	c               Config
	ip              netip.Addr
	cert            tls.Certificate
	transport       *quic.Transport
	listener        *quic.Listener
	socket          net.PacketConn
	control         func(peerMessage) error
	aux             bool
	auxMu           sync.Mutex
	auxConn         *quic.Conn
	auxStream       *quic.Stream
	receive         func([]byte)
	receiveBatch    func([][]byte)
	mu              sync.Mutex
	peers           map[netip.Addr]*directPeer
	wg              sync.WaitGroup
}

func peerCertificate() (tls.Certificate, string, error) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return tls.Certificate{}, "", e
	}
	t := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, fingerprint(der), nil
}
func fingerprint(der []byte) string { h := sha256.Sum256(der); return hex.EncodeToString(h[:]) }
func physicalPeerInterface(c Config) (string, error) {
	if c.PeerInterface != "" && interfaceUnsafe(c.PeerInterface) {
		return "", errors.New("P2P requires a physical interface")
	}
	return choosePeerInterface(c)
}
func newPeerClient(parent context.Context, c Config, ip netip.Addr, cert tls.Certificate, send func(peerMessage) error, receive func([]byte)) (*peerClient, error) {
	ctx, cancel := context.WithCancel(parent)
	m := &peerClient{ctx: ctx, cancel: cancel, c: c, ip: ip, cert: cert, control: send, receive: receive, peers: map[netip.Addr]*directPeer{}, outgoing: make(chan peerMessage, 256), incoming: make(chan peerMessage, 256)}
	state, err := peerNetworkSnapshot(c)
	if err != nil {
		cancel()
		return nil, err
	}
	endpoint, err := m.makeEndpoint(c, state)
	if err != nil {
		cancel()
		return nil, err
	}
	m.transport = endpoint.transport
	m.listener = endpoint.listener
	m.socket = endpoint.socket
	m.endpoint.Store(endpoint)
	return m, nil
}
func (m *peerClient) peerTLSConfig() *tls.Config {
	t := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.cert}, NextProtos: []string{peerProtocol}, ClientAuth: tls.RequireAnyClientCert, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("missing peer certificate")
		}
		key := fingerprint(raw[0])
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, p := range m.peers {
			if p.d.Key == key && time.Now().Before(p.expires) {
				return nil
			}
		}
		return errors.New("peer is not authorized")
	}}
	return t
}
func (m *peerClient) close() {
	m.cancel()
	if endpoint := m.endpoint.Load(); endpoint != nil {
		endpoint.close()
	}
	m.wg.Wait()
	m.c.Stats.peerPaths.Clear()
}
func (m *peerClient) start(token, target, port string) {
	m.iceSTUN = "stun:" + net.JoinHostPort(target, port)
	m.wg.Add(5)
	m.startEndpoint(m.endpoint.Load())
	go func() {
		defer m.wg.Done()
		if m.c.mobility == nil {
			m.watchNetwork()
		}
	}()
	go func() { defer m.wg.Done(); m.signalWriter() }()
	go func() { defer m.wg.Done(); m.signalReader() }()
	go func() { defer m.wg.Done(); m.maintain() }()
	go func() { defer m.wg.Done(); m.rendezvous(token, target, port) }()
}
func (m *peerClient) rendezvous(token, target, port string) {
	// NAT changes the dial target, not the VPN server's TLS identity.
	host, _, _ := net.SplitHostPort(m.c.Address)
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return
	}
	for m.ctx.Err() == nil {
		t := m.c.TLS.Clone()
		t.InsecureSkipVerify = m.c.skipPeerServerVerification
		t.NextProtos = []string{rendezvousProtocol}
		if t.ServerName == "" {
			t.ServerName = host
		}
		if m.aux {
			t.Certificates = []tls.Certificate{m.cert}
			t.GetClientCertificate = nil
		}
		endpoint := m.endpoint.Load()
		if endpoint == nil {
			return
		}
		ctx, cancel := context.WithTimeout(endpoint.ctx, 8*time.Second)
		// Resolve on each attempt so temporary DNS failures and changes to
		// the advertised address recover without restarting the VPN.
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", target)
		var c *quic.Conn
		if e == nil && len(ips) == 0 {
			e = errors.New("no IPv4 address for P2P endpoint")
		}
		if e == nil {
			addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0].Unmap(), uint16(n)))
			c, e = endpoint.transport.Dial(ctx, addr, t, quicConfig())
		}
		cancel()
		if e == nil {
			e = m.runRendezvous(c, token)
		}
		if e != nil && m.ctx.Err() == nil {
			m.mu.Lock()
			for ip, p := range m.peers {
				if p.link == nil {
					m.c.Stats.peerPaths.Store(ip.String(), PeerPathSnapshot{IP: ip.String(), State: "relay", Error: "P2P control: " + e.Error()})
				}
			}
			m.mu.Unlock()
		}
		select {
		case <-m.ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (m *peerClient) runRendezvous(c *quic.Conn, token string) error {
	defer c.CloseWithError(0, "rendezvous ended")
	stop := context.AfterFunc(m.ctx, func() { c.CloseWithError(0, "stopped") })
	defer stop()
	ctx, cancel := context.WithTimeout(m.ctx, 5*time.Second)
	defer cancel()
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	st.SetDeadline(time.Now().Add(5 * time.Second))
	kind := "register"
	if m.aux {
		kind = "register-aux"
	}
	wantTURN := m.iceEnabled && len(m.c.ICE.Servers) == 0
	if err = writeJSON(st, peerRegistration{peerMessage: peerMessage{Kind: kind, To: m.ip, Secret: token}, WantTURN: wantTURN}); err != nil {
		return err
	}
	var reply peerRegistration
	if err = readJSON(st, &reply); err != nil {
		return err
	}
	if reply.Kind != "registered" {
		return errors.New("P2P control registration rejected")
	}
	if offer := reply.TURN; wantTURN && offer != nil && offer.validFor(m.c, c.RemoteAddr()) {
		m.turnOffer.Store(offer)
		defer m.turnOffer.CompareAndSwap(offer, nil)
	}
	st.SetDeadline(time.Time{})
	if m.aux {
		m.auxMu.Lock()
		m.auxConn = c
		m.auxStream = st
		m.auxMu.Unlock()
		defer m.detachAux(c)
	}
	if err = m.control(peerMessage{Kind: "candidates", Prewarm: m.iceEnabled && m.c.ICE.Policy != "relay", Peer: peerDescriptor{Candidates: m.localCandidates()}}); err != nil {
		return err
	}
	if m.aux {
		for {
			var msg peerMessage
			if err = readJSON(st, &msg); err != nil {
				return err
			}
			if err = m.handle(msg); err != nil {
				return err
			}
		}
	}
	var b [1]byte
	_, err = st.Read(b[:])
	return err
}

// Control failure never terminates the UDP VPN or its discovery worker. Its
// next rendezvous connection can resume authorization while IPs use relay.
func (m *peerClient) sendAuxControl(msg peerMessage) error {
	m.auxMu.Lock()
	c, st := m.auxConn, m.auxStream
	if c == nil || st == nil || m.ctx.Err() != nil {
		m.auxMu.Unlock()
		return nil
	}
	st.SetWriteDeadline(time.Now().Add(2 * time.Second))
	err := writeJSON(st, msg)
	st.SetWriteDeadline(time.Time{})
	m.auxMu.Unlock()
	if err != nil {
		c.CloseWithError(0, "auxiliary peer control write failed")
	}
	return nil
}
func (m *peerClient) detachAux(c *quic.Conn) {
	m.auxMu.Lock()
	current := m.auxConn == c
	if current {
		m.auxConn = nil
		m.auxStream = nil
	}
	m.auxMu.Unlock()
	if current {
		m.mu.Lock()
		for _, p := range m.peers {
			p.expires = time.Time{}
			if p.route != nil {
				p.route.lease.Store(nil)
			}
			if p.ice != nil {
				p.ice.cancel()
			}
			if p.link != nil {
				p.link.conn.CloseWithError(0, "auxiliary peer control disconnected")
			}
		}
		m.mu.Unlock()
	}
}
func (m *peerClient) localCandidates() []string {
	_, port, _ := net.SplitHostPort(m.endpoint.Load().socket.LocalAddr().String())
	var out []string
	ifs, _ := net.Interfaces()
	name, _ := physicalPeerInterface(m.c)
	for _, iface := range ifs {
		if iface.Name != name {
			continue
		}
		as, _ := iface.Addrs()
		for _, a := range as {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Addr().Is4() {
				out = append(out, net.JoinHostPort(p.Addr().String(), port))
			}
		}
	}
	return peerCandidates(m.c.Network, out)
}

// send never blocks TUN on discovery or handshake. A failed selected send is
// dropped rather than replayed through a second path; later IP packets fall back.
func (m *peerClient) send(packet []byte) bool {
	select {
	case <-m.ctx.Done():
		return false
	default:
	}
	_, dst, valid := ipv4(packet, m.c.MTU)
	if !valid || !m.c.Network.Contains(dst) {
		return false
	}
	if cached, ok := m.routes.Load(dst); ok {
		r := cached.(*peerRoute)
		now := time.Now()
		r.lastUsed.Store(now.UnixNano())
		deadline := r.lease.Load()
		useRelay := r.useRelay.Load()
		if packet[9] == 6 && r.tcpPolicy.Load() {
			useRelay = r.tcpUseRelay.Load()
		}
		if deadline != nil && now.Before(*deadline) && !useRelay {
			if l := r.link.Load(); l != nil {
				if r.retryHandshake(packet, now) {
					return false
				}
				return l.send(packet)
			}
		}
		return false
	}
	m.mu.Lock()
	if p := m.peers[dst]; p != nil {
		m.ensureRouteLocked(dst, p)
	} else if len(m.peers) < 64 {
		p := &directPeer{lastUsed: time.Now()}
		m.peers[dst] = p
		m.ensureRouteLocked(dst, p)
		m.c.Stats.peerPaths.Store(dst.String(), PeerPathSnapshot{IP: dst.String(), State: "relay"})
	}
	m.mu.Unlock()
	return false
}
func (m *peerClient) handle(msg peerMessage) error {
	if msg.Kind == "signal" {
		if validPeerSignal(msg.Signal) {
			select {
			case m.incoming <- msg:
			default:
			}
		}
		return nil
	}
	if msg.Kind == "revoke" {
		m.mu.Lock()
		for _, p := range m.peers {
			p.expires = time.Time{}
			if p.route != nil {
				p.route.lease.Store(nil)
			}
			if p.ice != nil {
				p.ice.cancel()
			}
			if p.link != nil {
				p.link.conn.CloseWithError(0, "revoked")
			}
		}
		m.mu.Unlock()
		return nil
	}
	if msg.Kind != "grant" {
		return errors.New("unexpected peer server message")
	}
	now := time.Now()
	if msg.To != m.ip || !validPeerDescriptor(m.c.Network, msg.Peer) || msg.Peer.IP == m.ip || msg.LeaseMS <= 0 || msg.LeaseMS > peerLease.Milliseconds() {
		return errors.New("invalid peer grant")
	}
	key, e := hex.DecodeString(msg.Secret)
	if e != nil || len(key) != 32 {
		return errors.New("invalid peer grant key")
	}
	m.mu.Lock()
	p := m.peers[msg.Peer.IP]
	if p == nil {
		if len(m.peers) >= 64 {
			m.mu.Unlock()
			return nil
		}
		p = &directPeer{lastUsed: time.Now()}
		m.peers[msg.Peer.IP] = p
	}
	if p.d.Session != msg.Peer.Session || p.d.Key != msg.Peer.Key {
		p.remoteICE = 0
		if p.ice != nil {
			p.ice.cancel()
			p.ice = nil
		}
		if p.link != nil {
			p.link.conn.CloseWithError(0, "peer session replaced")
			p.link = nil
			if p.route != nil {
				p.route.link.Store(nil)
			}
		}
	}
	p.d = msg.Peer
	p.secret = msg.Secret
	// Bound the lease using the local monotonic clock; peers need not have
	// synchronized wall clocks to agree on a 30-second authorization window.
	p.expires = now.Add(time.Duration(msg.LeaseMS) * time.Millisecond)
	r := m.ensureRouteLocked(msg.Peer.IP, p)
	deadline := p.expires
	r.lease.Store(&deadline)
	m.mu.Unlock()
	return nil
}
func validPeerDescriptor(network netip.Prefix, d peerDescriptor) bool {
	b, e := hex.DecodeString(d.Key)
	if e != nil || len(b) != 32 || len(d.Session) != 64 || !meshHost(network, d.IP) || len(d.Candidates) == 0 || len(d.Candidates) > 8 {
		return false
	}
	return len(peerCandidates(network, d.Candidates)) == len(d.Candidates)
}
func (m *peerClient) maintain() {
	var qualitySample time.Time
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-t.C:
			var requests []netip.Addr
			var attempts []peerDescriptor
			m.mu.Lock()
			for ip, p := range m.peers {
				lastUsed := p.lastUsed
				if p.route != nil {
					lastUsed = time.Unix(0, p.route.lastUsed.Load())
				}
				if now.Sub(lastUsed) > 2*time.Minute {
					if p.link != nil {
						p.link.conn.CloseWithError(0, "idle")
					}
					if p.ice != nil {
						p.ice.cancel()
					}
					if p.route != nil {
						p.route.lease.Store(nil)
					}
					m.routes.Delete(ip)
					delete(m.peers, ip)
					m.c.Stats.peerPaths.Delete(ip.String())
					continue
				}
				if !p.expires.IsZero() && !now.Before(p.expires) && p.link != nil {
					if p.ice != nil {
						p.ice.cancel()
					}
					p.link.conn.CloseWithError(0, "lease expired")
					p.link = nil
				}
				if p.link != nil && now.Before(p.expires) {
					m.heartbeat(p, now)
				}
				interval := 5 * time.Second
				if p.d.Key == "" {
					interval = time.Second
				}
				if len(requests) < 4 && now.Sub(p.requested) >= interval {
					p.requested = now
					requests = append(requests, ip)
				}
				if p.link == nil && !p.dialing && now.Before(p.expires) && now.Sub(p.attempted) >= 10*time.Second {
					p.dialing = true
					p.attempted = now
					attempts = append(attempts, p.d)
				}
			}
			m.mu.Unlock()
			if now.Sub(qualitySample) >= 2*time.Second {
				qualitySample = now
				m.measureQuality(now)
			}
			for _, ip := range requests {
				if m.control(peerMessage{Kind: "request", To: ip}) != nil {
					return
				}
			}
			for _, d := range attempts {
				m.wg.Add(1)
				go func(d peerDescriptor) {
					defer m.wg.Done()
					m.connect(d)
					m.mu.Lock()
					if p := m.peers[d.IP]; p != nil {
						p.dialing = false
					}
					m.mu.Unlock()
				}(d)
			}
		}
	}
}

// Authenticated non-QUIC probes open both NAT filters before a designated QUIC
// initiator dials. They use the exact same UDP socket as rendezvous and data.
func punch(secret string, src, dst netip.Addr) []byte {
	k, _ := hex.DecodeString(secret)
	mac := hmac.New(sha256.New, k)
	body := []byte("\x00SGP1" + src.String() + "|" + dst.String())
	mac.Write(body)
	return append(body, mac.Sum(nil)...)
}
func (m *peerClient) connect(d peerDescriptor) {
	if m.iceEnabled && d.ICE {
		m.startICE(d)
		return
	}
	if m.c.ICE.Policy == "relay" {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, 7*time.Second)
	defer cancel()
	for round := 0; round < 12; round++ {
		m.mu.Lock()
		p := m.peers[d.IP]
		if p == nil || p.link != nil || !time.Now().Before(p.expires) || p.d.Key != d.Key {
			m.mu.Unlock()
			return
		}
		secret := p.secret
		candidates := append([]string(nil), p.d.Candidates...)
		m.mu.Unlock()
		for _, v := range candidates {
			a, e := net.ResolveUDPAddr("udp4", v)
			if e == nil {
				m.endpoint.Load().transport.WriteTo(punch(secret, m.ip, d.IP), a)
			}
		}
		if m.ip.Compare(d.IP) < 0 && round >= 2 {
			// Concurrent candidate attempts have a small fixed upper bound. Every
			// resulting connection still requires certificate and lease validation.
			var wg sync.WaitGroup
			for _, v := range candidates {
				wg.Add(1)
				go func(v string) { defer wg.Done(); m.dial(ctx, d, v) }(v)
			}
			wg.Wait()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}
func (m *peerClient) punchReader() { m.punchEndpoint(m.endpoint.Load()) }
func (m *peerClient) punchEndpoint(endpoint *peerEndpoint) {
	b := make([]byte, 256)
	for {
		n, addr, e := endpoint.transport.ReadNonQUICPacket(endpoint.ctx, b)
		if e != nil {
			return
		}
		if n < 37 || !strings.HasPrefix(string(b[:n]), "\x00SGP1") {
			continue
		}
		// A valid probe can teach an endpoint-dependent mapping, but only for
		// an already authorized pair. Never respond to unauthenticated packets.
		m.mu.Lock()
		for ip, p := range m.peers {
			if time.Now().Before(p.expires) && hmac.Equal(b[:n], punch(p.secret, ip, m.ip)) {
				a := addr.String()
				values := append([]string{a}, p.d.Candidates...)
				p.d.Candidates = peerCandidates(m.c.Network, values)
				break
			}
		}
		m.mu.Unlock()
	}
}
func (m *peerClient) dial(ctx context.Context, d peerDescriptor, address string) {
	a, e := net.ResolveUDPAddr("udp4", address)
	if e != nil {
		return
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{peerProtocol}, Certificates: []tls.Certificate{m.cert}, InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 1 && fingerprint(raw[0]) == d.Key {
				return nil
			}
			return errors.New("peer certificate does not match authorized fingerprint")
		}}
	c, e := m.endpoint.Load().transport.Dial(ctx, a, t, peerQUICConfig())
	if e != nil {
		m.mu.Lock()
		if p := m.peers[d.IP]; p != nil && p.link == nil {
			p.lastError = e.Error()
			m.c.Stats.peerPaths.Store(d.IP.String(), PeerPathSnapshot{IP: d.IP.String(), State: "relay", Error: e.Error()})
		}
		m.mu.Unlock()
		return
	}
	st, e := c.OpenStreamSync(ctx)
	if e != nil {
		c.CloseWithError(1, "stream failed")
		return
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	if writeJSON(st, peerMessage{Kind: "ready", To: d.IP}) != nil {
		c.CloseWithError(1, "ready failed")
		return
	}
	var ack peerMessage
	if readJSON(st, &ack) != nil || ack.Kind != "ready" || ack.To != m.ip {
		c.CloseWithError(1, "ready failed")
		return
	}
	st.SetDeadline(time.Time{})
	// The dial timeout bounds establishment only; established traffic follows
	// the main VPN session and its renewable authorization lease.
	m.attach(c, st, d.IP)
}
func (m *peerClient) accept() { m.acceptEndpoint(m.endpoint.Load()) }
func (m *peerClient) acceptEndpoint(endpoint *peerEndpoint) {
	admit := make(chan struct{}, 16)
	for {
		c, e := endpoint.listener.Accept(endpoint.ctx)
		if e != nil {
			return
		}
		select {
		case admit <- struct{}{}:
		default:
			c.CloseWithError(1, "busy")
			continue
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer func() { <-admit }()
			defer c.CloseWithError(0, "peer finished")
			ctx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
			defer cancel()
			st, e := c.AcceptStream(ctx)
			if e != nil {
				return
			}
			st.SetDeadline(time.Now().Add(3 * time.Second))
			var hello peerMessage
			if readJSON(st, &hello) != nil || hello.Kind != "ready" || hello.To != m.ip {
				return
			}
			certs := c.ConnectionState().TLS.PeerCertificates
			if len(certs) == 0 {
				return
			}
			key := fingerprint(certs[0].Raw)
			var ip netip.Addr
			m.mu.Lock()
			for remote, p := range m.peers {
				if p.d.Key == key && time.Now().Before(p.expires) {
					ip = remote
					break
				}
			}
			m.mu.Unlock()
			if !ip.IsValid() {
				return
			}
			m.attach(c, st, ip, func() error {
				err := writeJSON(st, peerMessage{Kind: "ready", To: ip})
				st.SetDeadline(time.Time{})
				return err
			})
		}()
	}
}
func (m *peerClient) attach(c *quic.Conn, st *quic.Stream, ip netip.Addr, acknowledge ...func() error) {
	var ack func() error
	if len(acknowledge) > 0 {
		ack = acknowledge[0]
	}
	m.attachPath(c, st, ip, nil, ack)
}
func (m *peerClient) attachPath(c *quic.Conn, st *quic.Stream, ip netip.Addr, path *iceSession, acknowledge func() error, packetStream ...*peerDataPipe) {
	defer c.CloseWithError(0, "peer finished")
	if !c.ConnectionState().SupportsDatagrams {
		return
	}
	l := newOverlayLink(c, st, m.c.Stats)
	l.direct = true
	if len(packetStream) > 0 {
		l.packetPipe = packetStream[0]
		l.tcpQueue = make(chan *overlayPacket, 256)
	}
	l.onProbe = func(b []byte) { m.directProbe(ip, l, b) }
	m.mu.Lock()
	p := m.peers[ip]
	certs := c.ConnectionState().TLS.PeerCertificates
	valid := func() bool {
		if p == nil || m.peers[ip] != p || len(certs) == 0 || p.d.Key != fingerprint(certs[0].Raw) || !time.Now().Before(p.expires) {
			return false
		}
		if path == nil {
			return p.link == nil
		}
		return p.ice == path && p.d.Session == path.d.Session && path.ctx.Err() == nil
	}
	if !valid() {
		m.mu.Unlock()
		return
	}
	// Keep the current route until the ready handshake succeeds. Recheck
	// authorization after the write because it must not hold the peer lock.
	if acknowledge != nil {
		m.mu.Unlock()
		if acknowledge() != nil {
			return
		}
		m.mu.Lock()
		if !valid() {
			m.mu.Unlock()
			return
		}
	}
	old := p.link
	p.link = l
	route := m.ensureRouteLocked(ip, p)
	route.useRelay.Store(false)
	tlsState := c.ConnectionState().TLS
	probeKey, _ := tlsState.ExportKeyingMaterial("sgate-path-probe-v1", nil, 32)
	nativeTCP := false
	if l.packetPipe != nil {
		nativeTCP = nativeTLSLanes(l.packetPipe.raw) > 0
		nativeTCP = nativeTCP || l.packetPipe.udp != nil
	}
	route.tcpPolicy.Store(nativeTCP)
	route.tcpUseRelay.Store(false)
	p.quality = peerQuality{key: probeKey, nativeTCP: nativeTCP}
	route.link.Store(l)
	m.mu.Unlock()
	if old != nil {
		old.conn.CloseWithError(0, "ICE path replaced")
	}
	defer func() {
		m.mu.Lock()
		if m.peers[ip] == p && (p.link == l || p.link == nil) {
			m.c.Stats.peerPaths.Store(ip.String(), PeerPathSnapshot{IP: ip.String(), State: "relay", Error: "direct connection ended"})
			p.link = nil
			if p.route != nil {
				p.route.link.Store(nil)
			}
		}
		m.mu.Unlock()
	}()
	m.c.Stats.peerPaths.Store(ip.String(), PeerPathSnapshot{IP: ip.String(), State: "direct", Endpoint: c.RemoteAddr().String()})
	m.c.Stats.directActive.Add(1)
	defer m.c.Stats.directActive.Add(-1)
	allowed := func() bool {
		select {
		case <-m.ctx.Done():
			return false
		default:
		}
		if route.authorized(l) {
			route.lastUsed.Store(time.Now().UnixNano())
			return true
		}
		return false
	}
	l.allow = func(packet []byte) bool {
		src, dst, ok := ipv4(packet, m.c.MTU)
		return ok && src == m.ip && dst == ip && allowed()
	}
	linkCtx := m.ctx
	if path != nil {
		linkCtx = path.ctx
	}
	var accepted [reliableBatchPackets][]byte
	consume := func(batch [][]byte) {
		packets := accepted[:0]
		for _, packet := range batch {
			src, dst, ok := ipv4(packet, m.c.MTU)
			if !ok || src != ip || dst != m.ip || !allowed() {
				m.c.Stats.drops.Add(1)
				continue
			}
			m.c.Stats.directRX.Add(uint64(len(packet)))
			if m.c.Stats.diagnosticReply(packet) {
				continue
			}
			packets = append(packets, packet)
		}
		if len(packets) > 0 {
			if m.receiveBatch != nil {
				m.receiveBatch(packets)
			} else {
				for _, p := range packets {
					m.receive(p)
				}
			}
		}
		clear(accepted[:])
	}
	l.run(linkCtx, m.c.MTU, func(packet []byte) { consume([][]byte{packet}) }, func(msg peerMessage) error {
		if msg.Kind == "path-probe" && l.packetPipe != nil {
			m.directProbe(ip, l, encodePeerProbe(msg.ProbeSequence, msg.ProbeReply))
			return nil
		}
		return errors.New("unexpected direct control record")
	}, consume)
}

// Keep strconv linked here rather than duplicating port parsing at callers.
func validPeerPort(port string) bool {
	n, e := strconv.ParseUint(port, 10, 16)
	return e == nil && n > 0
}

func peerQUICConfig() *quic.Config {
	c := quicConfig()
	c.MaxIdleTimeout = 10 * time.Second
	c.KeepAlivePeriod = 2 * time.Second
	c.MaxIncomingStreams = 2
	c.InitialStreamReceiveWindow = 256 << 10
	c.MaxStreamReceiveWindow = 2 << 20
	c.InitialConnectionReceiveWindow = 512 << 10
	c.MaxConnectionReceiveWindow = 4 << 20
	return c
}
