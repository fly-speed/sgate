package vpn

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/quic-go/quic-go"
)

type iceSession struct {
	ctx              context.Context
	cancel           context.CancelFunc
	agent            *ice.Agent
	d                peerDescriptor
	generation       string
	remoteGeneration string
	ufrag, password  string
	commands         chan peerSignal
	created          time.Time
	state            atomic.Int32
	selected         atomic.Pointer[icePathInfo]
	lanCandidateIPs  sync.Map
	lanLocalIPs      sync.Map
	lanRemoteCount   atomic.Int32
	started          bool
	localCount       atomic.Int32
	serial           uint64
}
type icePathInfo struct {
	Local, Remote, Kind   string
	HostPair              bool
	LocalType, RemoteType string
}

func (m *peerClient) queueSignal(d peerDescriptor, s peerSignal, ctx context.Context) {
	msg := peerMessage{Kind: "signal", To: d.IP, Session: d.Session, Signal: &s}
	select {
	case m.outgoing <- msg:
	case <-ctx.Done():
	case <-m.ctx.Done():
	}
}
func (m *peerClient) signalWriter() {
	for {
		select {
		case <-m.ctx.Done():
			return
		case msg := <-m.outgoing:
			m.mu.Lock()
			p := m.peers[msg.To]
			current := p != nil && p.ice != nil && p.ice.generation == msg.Signal.Generation && p.ice.ctx.Err() == nil
			m.mu.Unlock()
			if !current {
				continue
			}
			if m.control(msg) != nil {
				return
			}
		}
	}
}
func (m *peerClient) signalReader() {
	for {
		select {
		case <-m.ctx.Done():
			return
		case msg := <-m.incoming:
			m.handlePeerSignal(msg)
		}
	}
}
func (m *peerClient) handlePeerSignal(msg peerMessage) {
	if !validPeerSignal(msg.Signal) {
		return
	}
	m.mu.Lock()
	p := m.peers[msg.Peer.IP]
	valid := p != nil && p.d.Key == msg.Peer.Key && p.d.Session == msg.Peer.Session && time.Now().Before(p.expires)
	m.mu.Unlock()
	if !valid {
		return
	}
	if !m.iceEnabled || !msg.Peer.ICE {
		return
	}
	m.iceMu.Lock()
	defer m.iceMu.Unlock()
	if msg.Signal.Kind == "offer" {
		if m.ip.Compare(msg.Peer.IP) < 0 {
			return
		}
		m.mu.Lock()
		if msg.Signal.Serial < p.remoteICE || (msg.Signal.Serial == p.remoteICE && p.ice != nil && p.ice.remoteGeneration != msg.Signal.Generation) {
			m.mu.Unlock()
			return
		}
		p.remoteICE = msg.Signal.Serial
		i := p.ice
		m.mu.Unlock()
		if i == nil || i.ctx.Err() != nil || i.remoteGeneration != msg.Signal.Generation {
			if i != nil {
				i.cancel()
			}
			var err error
			i, err = m.newICESession(msg.Peer, msg.Signal.Generation)
			if err != nil {
				return
			}
			m.mu.Lock()
			if m.peers[msg.Peer.IP] != p || p.d.Session != msg.Peer.Session {
				m.mu.Unlock()
				i.cancel()
				i.agent.Close()
				return
			}
			p.ice = i
			m.mu.Unlock()
			m.wg.Add(1)
			go func() { defer m.wg.Done(); m.runICE(i, false) }()
		}
		m.queueSignal(i.d, peerSignal{Kind: "answer", Serial: i.serial, Generation: i.generation, RemoteGeneration: i.remoteGeneration, Ufrag: i.ufrag, Password: i.password}, i.ctx)
	}
	m.mu.Lock()
	i := p.ice
	m.mu.Unlock()
	if i == nil || i.ctx.Err() != nil {
		return
	}
	select {
	case i.commands <- *msg.Signal:
	default:
	}
}
func (m *peerClient) startICE(d peerDescriptor) {
	if m.ip.Compare(d.IP) > 0 {
		return
	}
	m.iceMu.Lock()
	defer m.iceMu.Unlock()
	m.mu.Lock()
	p := m.peers[d.IP]
	if p == nil || p.d.Session != d.Session {
		m.mu.Unlock()
		return
	}
	old := p.ice
	if old != nil && old.ctx.Err() == nil {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	i, err := m.newICESession(d, "")
	if err != nil {
		m.c.Stats.peerPaths.Store(d.IP.String(), PeerPathSnapshot{IP: d.IP.String(), State: "relay", Error: "ICE initialization failed"})
		return
	}
	m.mu.Lock()
	if m.peers[d.IP] != p || p.d.Session != d.Session {
		m.mu.Unlock()
		i.cancel()
		i.agent.Close()
		return
	}
	p.ice = i
	m.mu.Unlock()
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.runICE(i, true) }()
}
func (m *peerClient) newICESession(d peerDescriptor, remote string) (_ *iceSession, resultErr error) {
	ctx, cancel := context.WithCancel(m.ctx)
	defer func() {
		if resultErr != nil {
			cancel()
		}
	}()
	cfg := m.sessionICE()
	urls, err := iceURLs(cfg)
	if err != nil {
		return nil, err
	}
	if m.iceSTUN != "" {
		u, e := stun.ParseURI(m.iceSTUN)
		if e == nil {
			urls = append(urls, u)
		}
	}
	n, err := newICEPhysicalNet(m.c, ctx)
	if err != nil {
		return nil, err
	}
	if m.c.iceNet != nil {
		n = m.c.iceNet
	}
	options := []ice.AgentOption{ice.WithUrls(urls), ice.WithNet(n), ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}), ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled), ice.WithDisconnectedTimeout(4 * time.Second), ice.WithFailedTimeout(6 * time.Second), ice.WithKeepaliveInterval(time.Second), ice.WithSTUNGatherTimeout(3 * time.Second), ice.WithContinualGatheringPolicy(ice.GatherContinually), ice.WithNetworkMonitorInterval(2 * time.Second), ice.WithRenomination(ice.DefaultNominationValueGenerator()), ice.WithAutomaticRenomination(5 * time.Second), ice.WithInterfaceFilter(func(name string) bool { return !interfaceUnsafe(name) }), ice.WithIPFilter(func(ip net.IP) bool {
		addr, ok := netip.AddrFromSlice(ip)
		return ok && !m.c.Network.Contains(addr.Unmap()) && !addr.IsLinkLocalUnicast()
	}), ice.WithRemoteIPFilter(func(ip net.IP) bool {
		addr, ok := netip.AddrFromSlice(ip)
		return ok && !m.c.Network.Contains(addr.Unmap()) && !addr.IsMulticast() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast()
	})}
	if iface, e := net.InterfaceByName(m.c.PeerInterface); e == nil && iface.Flags&net.FlagLoopback != 0 {
		options = append(options, ice.WithIncludeLoopback())
	}
	if m.c.ICE.Policy == "relay" {
		options = append(options, ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeRelay}))
	}
	proxy, err := newICETURNProxy(n, cfg, ctx)
	if err != nil {
		return nil, err
	}
	options = append(options, ice.WithProxyDialer(proxy))
	agent, err := ice.NewAgentWithOptions(options...)
	if err != nil {
		return nil, err
	}
	var gen [16]byte
	if _, err = rand.Read(gen[:]); err != nil {
		cancel()
		agent.Close()
		return nil, err
	}
	i := &iceSession{ctx: ctx, cancel: cancel, agent: agent, d: d, serial: m.iceSerial.Add(1), generation: hex.EncodeToString(gen[:]), remoteGeneration: remote, commands: make(chan peerSignal, 64), created: time.Now()}
	i.ufrag, i.password, err = agent.GetLocalUserCredentials()
	if err != nil {
		cancel()
		agent.Close()
		return nil, err
	}
	agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			return
		}
		if i.localCount.Add(1) > 64 {
			return
		}
		if c.Type() == ice.CandidateTypeHost {
			if ip, e := netip.ParseAddr(c.Address()); e == nil {
				i.lanLocalIPs.Store(ip.Unmap(), struct{}{})
			}
		}
		m.queueSignal(d, peerSignal{Kind: "candidate", Serial: i.serial, Generation: i.generation, Candidate: c.Marshal()}, ctx)
	})
	agent.OnConnectionStateChange(func(state ice.ConnectionState) {
		i.state.Store(int32(state))

		if state == ice.ConnectionStateFailed {
			i.cancel()
		}
	})
	agent.OnSelectedCandidatePairChange(func(local, remote ice.Candidate) {
		kind := "direct"
		if local.Type() == ice.CandidateTypeRelay || remote.Type() == ice.CandidateTypeRelay {
			kind = "turn"
		}
		i.selected.Store(&icePathInfo{LocalType: local.Type().String(), RemoteType: remote.Type().String(), HostPair: lanCandidateType(local.Type()) && lanCandidateType(remote.Type()), Local: net.JoinHostPort(local.Address(), strconv.Itoa(local.Port())), Remote: net.JoinHostPort(remote.Address(), strconv.Itoa(remote.Port())), Kind: kind})
	})
	return i, nil
}
func (m *peerClient) runICE(i *iceSession, controlling bool) {
	defer i.agent.Close()
	defer i.cancel() // Release gathering/dialing callbacks before Agent.Close waits.
	if controlling {
		m.queueSignal(i.d, peerSignal{Kind: "offer", Serial: i.serial, Generation: i.generation, Ufrag: i.ufrag, Password: i.password}, i.ctx)
	}
	if err := i.agent.GatherCandidates(); err != nil {
		return
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	var connDone <-chan struct{}
	pending := []peerSignal{}
	seen := map[string]bool{}
	addCandidate := func(s peerSignal) {
		if s.Generation != i.remoteGeneration || seen[s.Candidate] || len(seen) >= 64 {
			return
		}
		candidate, e := ice.UnmarshalCandidate(s.Candidate)
		if e == nil {
			seen[s.Candidate] = true
			i.rememberLANCandidate(candidate)
			i.agent.AddRemoteCandidate(candidate)
		}
	}
	for {
		select {
		case <-i.ctx.Done():
			return
		case <-connDone:
			return
		case <-ticker.C:
			if !i.started && time.Since(i.created) > 20*time.Second {
				return
			}
			if controlling && !i.started {
				m.queueSignal(i.d, peerSignal{Kind: "offer", Serial: i.serial, Generation: i.generation, Ufrag: i.ufrag, Password: i.password}, i.ctx)
			}
		case signal := <-i.commands:
			if signal.Kind == "candidate" {
				if i.remoteGeneration == "" {
					if len(pending) < 64 {
						pending = append(pending, signal)
					}
				} else {
					addCandidate(signal)
				}
				continue
			}
			if (signal.Kind != "offer" && signal.Kind != "answer") || i.started {
				continue
			}
			if controlling && signal.RemoteGeneration != i.generation {
				continue
			}
			if !controlling && signal.Generation != i.remoteGeneration {
				continue
			}
			if controlling {
				i.remoteGeneration = signal.Generation
			}
			for _, candidate := range pending {
				addCandidate(candidate)
			}
			pending = nil
			var c *ice.Conn
			var err error
			if controlling {
				c, err = i.agent.StartDial(signal.Ufrag, signal.Password)
			} else {
				c, err = i.agent.StartAccept(signal.Ufrag, signal.Password)
			}
			if err != nil {
				return
			}
			i.started = true
			done := make(chan struct{})
			connDone = done
			m.wg.Add(1)
			go func() { defer m.wg.Done(); defer close(done); m.secureICE(i, c, controlling) }()
		}
	}
}

// QUIC sees stable addresses while ICE switches real candidate pairs. This
// preserves QUIC keys and packet numbers across nomination/TURN path changes.
type icePacketConn struct {
	net.Conn
	local, remote *net.UDPAddr
}

func (c *icePacketConn) LocalAddr() net.Addr { return c.local }
func (c *icePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, e := c.Conn.Read(p)
	return n, c.remote, e
}
func (c *icePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Conn.Write(p) }
func (m *peerClient) secureICE(i *iceSession, c *ice.Conn, dial bool) {
	ctx, cancel := context.WithTimeout(i.ctx, 25*time.Second)
	defer cancel()
	if i.agent.AwaitConnect(ctx) != nil {
		return
	}
	pc := &icePacketConn{Conn: c, local: &net.UDPAddr{IP: net.IP(m.ip.AsSlice()), Port: 1}, remote: &net.UDPAddr{IP: net.IP(i.d.IP.AsSlice()), Port: 1}}
	transport := &quic.Transport{Conn: pc}
	defer transport.Close()
	stop := context.AfterFunc(i.ctx, func() { c.Close() })
	defer stop()
	t := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.cert}, NextProtos: []string{peerProtocol}, InsecureSkipVerify: dial, ClientAuth: tls.RequireAnyClientCert, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 1 && fingerprint(raw[0]) == i.d.Key {
			return nil
		}
		return errors.New("ICE peer certificate mismatch")
	}}
	var conn *quic.Conn
	var st *quic.Stream
	var err error
	quicConfig := peerQUICConfig()
	// A candidate switch is invisible to QUIC's stable virtual addresses.
	// Keep packets at 1200 bytes so a larger old-path PMTU cannot black-hole
	// data after nomination moves to a smaller TURN/physical path.
	quicConfig.DisablePathMTUDiscovery = true
	if dial {
		conn, err = transport.Dial(ctx, pc.remote, t, quicConfig)
		if err == nil {
			st, err = conn.OpenStreamSync(ctx)
		}
	} else {
		var listener *quic.Listener
		listener, err = transport.Listen(t, quicConfig)
		if err == nil {
			defer listener.Close()
			conn, err = listener.Accept(ctx)
		}
		if err == nil {
			st, err = conn.AcceptStream(ctx)
		}
	}
	if err != nil {
		return
	}
	defer conn.CloseWithError(0, "ICE session ended")
	st.SetDeadline(time.Now().Add(5 * time.Second))
	var msg peerMessage
	if dial {
		addresses := m.lanAddresses(i, 0)
		offerTCP, offerUDP := len(addresses) > 0, len(m.lanAddresses(i, m.c.MTU+96)) > 0
		err = writeJSON(st, peerMessage{Kind: "ready", To: i.d.IP, PacketStream: true, LANAddresses: addresses, LANUDP: offerUDP, LANTCP: offerTCP})
		if err == nil {
			err = readJSON(st, &msg)
		}
		if err != nil || msg.Kind != "ready" || msg.To != m.ip {
			return
		}
		if !m.rememberLANAddresses(i, msg.LANAddresses) {
			return
		}
		if msg.LANTCP && !offerTCP || msg.LANUDP && !offerUDP {
			return
		}
		st.SetDeadline(time.Time{})
		m.attachICEData(conn, st, i.d.IP, i, msg.PacketStream, msg.LANTCP, msg.LANUDP)
	} else {
		if readJSON(st, &msg) != nil || msg.Kind != "ready" || msg.To != m.ip {
			return
		}
		if !m.rememberLANAddresses(i, msg.LANAddresses) {
			return
		}
		msg.LANTCP = msg.LANTCP && m.lanTCPAvailable(i)
		msg.LANUDP = msg.LANUDP && m.lanUDPAvailable(i)
		if writeJSON(st, peerMessage{Kind: "ready", To: i.d.IP, PacketStream: msg.PacketStream, LANAddresses: m.lanAddresses(i, 0), LANUDP: msg.LANUDP, LANTCP: msg.LANTCP}) != nil {
			return
		}
		st.SetDeadline(time.Time{})
		m.attachICEData(conn, st, i.d.IP, i, msg.PacketStream, msg.LANTCP, msg.LANUDP)
	}
}

func lanCandidateType(t ice.CandidateType) bool {
	return t == ice.CandidateTypeHost || t == ice.CandidateTypePeerReflexive
}

// Called only after generation/authentication and the 64-candidate bound have
// been checked. Pion adds candidates asynchronously; keep the announced IPs
// available synchronously for the subsequent authenticated data negotiation.
func (i *iceSession) rememberLANCandidate(candidate ice.Candidate) {
	if lanCandidateType(candidate.Type()) {
		if ip, e := netip.ParseAddr(candidate.Address()); e == nil {
			i.rememberLANRemoteIP(ip)
		}
	}
}

func (i *iceSession) rememberLANRemoteIP(ip netip.Addr) {
	ip = ip.Unmap()
	if _, known := i.lanCandidateIPs.Load(ip); known {
		return
	}
	if i.lanRemoteCount.Add(1) > 64 {
		i.lanRemoteCount.Add(-1)
		return
	}
	if _, loaded := i.lanCandidateIPs.LoadOrStore(ip, struct{}{}); loaded {
		i.lanRemoteCount.Add(-1)
	}
}
