package vpn

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

const peerProtocol = "sgate-peer-v1"
const rendezvousProtocol = "sgate-rendezvous-v1"
const peerAuxChallengeMarker = ":peer-aux-v1:"
const peerLease = 30 * time.Second

type peerDescriptor struct {
	ICE        bool       `json:"ice,omitempty"`
	IP         netip.Addr `json:"ip"`
	Session    string     `json:"session"`
	Key        string     `json:"key"`
	Candidates []string   `json:"candidates"`
}
type peerMessage struct {
	Prewarm         bool                      `json:"prewarm,omitempty"`
	MeshAddress     *meshAddressAdvertisement `json:"mesh_address,omitempty"`
	TCPDataLanes    int                       `json:"tcp_data_lanes,omitempty"`
	TCPDataLaneMask uint8                     `json:"tcp_data_lane_mask,omitempty"`
	LANWireless     bool                      `json:"lan_wireless,omitempty"`
	LANAddresses    []string                  `json:"lan_addresses,omitempty"`
	LANUDP          bool                      `json:"lan_udp,omitempty"`
	UDPDataEndpoint string                    `json:"udp_data_endpoint,omitempty"`
	LANTCP          bool                      `json:"lan_tcp,omitempty"`
	TCPDataEndpoint string                    `json:"tcp_data_endpoint,omitempty"`
	PacketStream    bool                      `json:"packet_stream,omitempty"`
	ProbeSequence   uint64                    `json:"probe_sequence,omitempty"`
	ProbeReply      bool                      `json:"probe_reply,omitempty"`
	MeshMetric      *meshMetric               `json:"mesh_metric,omitempty"`
	MeshDraining    []string                  `json:"mesh_draining,omitempty"`
	MeshPathDetails [][]meshHopState          `json:"mesh_path_details,omitempty"`
	MeshPaths       [][]string                `json:"mesh_paths,omitempty"`
	MeshVisited     []string                  `json:"mesh_visited,omitempty"`
	MeshHopLimit    int                       `json:"mesh_hop_limit,omitempty"`
	MeshNeighbors   uint64                    `json:"mesh_neighbors,omitempty"`
	MeshNeighborIDs []string                  `json:"mesh_neighbor_ids,omitempty"`
	MeshOrigin      string                    `json:"mesh_origin,omitempty"`
	MeshDestination string                    `json:"mesh_destination,omitempty"`
	MeshForward     *peerMessage              `json:"mesh_forward,omitempty"`
	Signal          *peerSignal               `json:"signal,omitempty"`
	Kind            string                    `json:"kind"`
	To              netip.Addr                `json:"to,omitempty"`
	Session         string                    `json:"session,omitempty"`
	Peer            peerDescriptor            `json:"peer,omitempty"`
	Secret          string                    `json:"secret,omitempty"`
	LeaseMS         int64                     `json:"lease_ms,omitempty"`
}
type peerServerSession struct {
	prewarm     bool
	warmed      time.Time
	ice         bool
	token       string
	id          string
	key         string
	rendezvous  *quic.Conn
	aux         bool
	auxStream   *quic.Stream
	ready       bool
	candidates  []string
	lastRequest time.Time
	requests    int
	lastSignal  time.Time
	signals     int
}

func (p *peer) sendControl(m peerMessage) error {
	p.controlMu.Lock()
	defer p.controlMu.Unlock()
	p.control.SetDeadline(time.Now().Add(2 * time.Second))
	err := writeJSON(p.control, m)
	p.control.SetDeadline(time.Time{})
	if err != nil {
		p.conn.CloseWithError(0, "peer control write failed")
	}
	return err
}
func listenPeerRendezvous(c Config) (*overlayListener, error) {
	if c.TLS == nil || (len(c.TLS.Certificates) == 0 && c.TLS.GetCertificate == nil) {
		return nil, errors.New("P2P rendezvous requires a server TLS certificate")
	}
	t := c.TLS.Clone()
	t.NextProtos = []string{rendezvousProtocol}
	// Legacy rendezvous clients need not send a certificate. Auxiliary-control
	// clients must prove possession of the exact key bound by the VPN hello.
	t.ClientAuth = tls.RequestClientCert
	t.ClientCAs = nil
	listener, err := listenOverlay(c.PeerListen, t, quicConfig())
	if err != nil {
		return nil, err
	}
	// quic-go drops non-QUIC datagrams until the first ReadNonQUICPacket.
	// Arm its queue before publishing the port, without waiting for traffic.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := listener.transport.ReadNonQUICPacket(ctx, nil); err != nil && !errors.Is(err, context.Canceled) {
		listener.Close()
		return nil, err
	}
	return listener, nil
}
func (s *Server) preparePeerSession(p *peer, h hello, w *welcome) error {
	if s.peerListener == nil || h.PeerKey == "" {
		return nil
	}
	if _, udp := p.conn.(*udpConnection); udp && !h.PeerAux {
		return nil
	}
	b, e := hex.DecodeString(h.PeerKey)
	if e != nil || len(b) != 32 {
		return errors.New("invalid peer certificate fingerprint")
	}
	token, e := randomNonce()
	if e != nil {
		return e
	}
	id, e := randomNonce()
	if e != nil {
		return e
	}
	_, port, _ := net.SplitHostPort(s.peerListener.Addr().String())
	// Legacy clients can still use a remapped port on the VPN server host.
	if s.cfg.PeerAdvertise != "" {
		host, mappedPort, _ := net.SplitHostPort(s.cfg.PeerAdvertise)
		port = mappedPort
		if h.PeerHost {
			w.PeerHost = host
		}
	}
	w.PeerPort = port
	w.PeerToken = token
	w.PeerAux = h.PeerAux
	w.PeerICE = h.PeerICE
	s.mu.Lock()
	p.peerSession = &peerServerSession{token: token, id: id, key: h.PeerKey, aux: h.PeerAux, ice: h.PeerICE}
	s.mu.Unlock()
	if !h.PeerAux {
		p.controlMessage = func(m peerMessage) error { return s.clientPeerMessage(p, m) }
	}
	return nil
}
func (s *Server) servePeerRendezvous(ctx context.Context) {
	var workers chan struct{} = make(chan struct{}, 64)
	for {
		c, e := s.peerListener.Accept(ctx)
		if e != nil {
			return
		}
		select {
		case workers <- struct{}{}:
		default:
			c.CloseWithError(1, "busy")
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-workers }()
			defer c.CloseWithError(0, "rendezvous closed")
			auth, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			st, e := c.AcceptStream(auth)
			if e != nil {
				return
			}
			st.SetDeadline(time.Now().Add(5 * time.Second))
			var m peerRegistration
			if readJSON(st, &m) != nil || (m.Kind != "register" && m.Kind != "register-aux") {
				return
			}
			s.mu.Lock()
			p := s.peers[m.To]
			aux := m.Kind == "register-aux"
			valid := p != nil && p.peerSession != nil && p.peerSession.ready && p.conn.Context().Err() == nil && !p.accountRevoked.Load() && p.peerSession.aux == aux && subtle.ConstantTimeCompare([]byte(m.Secret), []byte(p.peerSession.token)) == 1
			certs := c.ConnectionState().TLS.PeerCertificates
			if valid && aux {
				valid = len(certs) > 0 && fingerprint(certs[0].Raw) == p.peerSession.key
			}
			var old *quic.Conn
			if valid {
				old = p.peerSession.rendezvous
				p.peerSession.rendezvous = c
				p.peerSession.auxStream = nil
			}
			s.mu.Unlock()
			if !valid {
				return
			}
			if old != nil {
				old.CloseWithError(0, "rendezvous replaced")
			}
			reply := peerRegistration{peerMessage: peerMessage{Kind: "registered"}}
			if m.WantTURN {
				reply.TURN = s.issueTURN(func() bool {
					s.mu.Lock()
					defer s.mu.Unlock()
					return s.peers[p.ip] == p && p.peerSession != nil && p.peerSession.ice &&
						p.peerSession.rendezvous == c && c.Context().Err() == nil && p.conn.Context().Err() == nil &&
						!p.accountRevoked.Load() && !p.noRelay.Load() && s.cfg.Live.Snapshot().AllowClientToClient
				})
				if reply.TURN != nil {
					defer s.turn.sessions.Delete(reply.TURN.Username)
				}
			}
			if writeJSON(st, reply) != nil {
				return
			}
			st.SetDeadline(time.Time{})
			stop := context.AfterFunc(p.conn.Context(), func() { c.CloseWithError(0, "main session closed") })
			defer stop()
			stop2 := context.AfterFunc(ctx, func() { c.CloseWithError(0, "server closed") })
			defer stop2()
			defer func() {
				s.mu.Lock()
				if p.peerSession.rendezvous == c {
					p.peerSession.rendezvous = nil
					p.peerSession.auxStream = nil
				}
				s.mu.Unlock()
			}()
			if aux {
				s.mu.Lock()
				if p.peerSession.rendezvous == c {
					p.peerSession.auxStream = st
				}
				s.mu.Unlock()
				for {
					var msg peerMessage
					if readJSON(st, &msg) != nil {
						return
					}
					s.mu.Lock()
					current := s.peers[p.ip] == p && p.peerSession.rendezvous == c && !p.accountRevoked.Load() && p.conn.Context().Err() == nil
					s.mu.Unlock()
					if !current || s.clientPeerMessage(p, msg) != nil {
						return
					}
				}
			}
			// Legacy rendezvous only observes the endpoint; its control messages
			// continue on the verified primary VPN channel.
			var b [1]byte
			st.Read(b[:])
		}()
	}
}
func peerCandidates(network netip.Prefix, values []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		a, e := netip.ParseAddrPort(v)
		if e != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || network.Contains(a.Addr()) || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) == 8 {
			break
		}
	}
	return out
}
func (s *Server) descriptorLocked(p *peer) (peerDescriptor, bool) {
	if p == nil || p.peerSession == nil || p.accountRevoked.Load() || p.conn.Context().Err() != nil || (p.peerSession.rendezvous == nil || p.peerSession.rendezvous.Context().Err() != nil) || (p.peerSession.aux && p.peerSession.auxStream == nil) {
		return peerDescriptor{}, false
	}
	ps := p.peerSession
	values := append([]string{ps.rendezvous.RemoteAddr().String()}, ps.candidates...)
	return peerDescriptor{IP: p.ip, Session: ps.id, Key: ps.key, Candidates: peerCandidates(s.cfg.Network, values), ICE: ps.ice}, true
}
func (s *Server) clientPeerMessage(p *peer, m peerMessage) error {
	switch m.Kind {
	case "signal":
		return s.routePeerSignal(p, m)
	case "candidates":
		s.mu.Lock()
		ps := p.peerSession
		ps.candidates = peerCandidates(s.cfg.Network, m.Peer.Candidates)
		first := !ps.prewarm && ps.ice && m.Prewarm
		ps.prewarm = ps.prewarm || first
		d, ok := s.warmDescriptorLocked(p)
		s.mu.Unlock()
		if first && ok && s.cfg.Live.Snapshot().AllowClientToClient {
			s.prewarmPeers(d)
		}
		return nil
	case "request":
		s.mu.Lock()
		d, ok := s.descriptorLocked(p)
		if time.Since(p.peerSession.lastRequest) >= time.Second {
			p.peerSession.lastRequest = time.Now()
			p.peerSession.requests = 0
		}
		limited := p.peerSession.requests >= 32
		p.peerSession.requests++
		s.mu.Unlock()
		if !ok || limited || !s.cfg.Live.Snapshot().AllowClientToClient || m.To == p.ip {
			return nil
		}
		request := peerMessage{Kind: "request", To: m.To, Peer: d}
		if s.cfg.clientIPValid(m.To) {
			return s.grantPeer(request)
		}
		if s.mesh != nil {
			n, exists := s.cfg.Mesh.owner(m.To)
			if exists && m.To != n.IP && n.Pool.Contains(m.To) {
				s.mesh.message(n.ID, request)
			}
		}
		return nil
	default:
		return errors.New("unknown VPN peer control message")
	}
}
func (s *Server) grantPeer(m peerMessage) error {
	if !s.cfg.Live.Snapshot().AllowClientToClient {
		return nil
	}
	s.mu.Lock()
	target := s.peers[m.To]
	d, ok := s.descriptorLocked(target)
	if ok && m.Prewarm {
		ok = warmEligible(target, d) && m.Session == d.Session && samePeerExit(d, m.Peer)
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	secret, e := randomNonce()
	if e != nil {
		return e
	}
	lease := peerLease.Milliseconds()
	a := peerMessage{Kind: "grant", To: m.Peer.IP, Session: m.Peer.Session, Peer: d, Secret: secret, LeaseMS: lease}
	b := peerMessage{Kind: "grant", To: d.IP, Session: d.Session, Peer: m.Peer, Secret: secret, LeaseMS: lease}
	// Both deliveries share the policy-gated writer with revocations. A grant
	// started before a policy change must never renew a lease after its revoke.
	s.deliverPeerGrant(b)
	s.deliverPeerGrant(a)
	return nil
}
func (s *Server) deliverPeerGrant(m peerMessage) {
	if !s.cfg.Live.Snapshot().AllowClientToClient {
		return
	}
	s.mu.Lock()
	p := s.peers[m.To]
	valid := p != nil && p.peerSession != nil && p.peerSession.id == m.Session && !p.accountRevoked.Load()
	s.mu.Unlock()
	if valid {
		s.sendPeerControl(p, m, true)
		return
	}
	if s.mesh != nil {
		n, ok := s.cfg.Mesh.owner(m.To)
		if ok && n.ID != s.cfg.Mesh.ID {
			s.mesh.message(n.ID, m)
		}
	}
}
func (s *Server) meshPeerMessage(n MeshMember, m peerMessage) error {
	switch m.Kind {
	case "signal":
		if !n.Pool.Contains(m.Peer.IP) || !s.cfg.clientIPValid(m.To) {
			return errors.New("invalid signal route ownership")
		}
		s.deliverPeerSignal(m)
		return nil
	case "revoke":
		if m.Peer.IP != n.IP {
			return errors.New("invalid revocation owner")
		}
		s.revokePeers()
		return nil
	case "request":
		if !n.Pool.Contains(m.Peer.IP) {
			return errors.New("invalid mesh peer request ownership")
		}
		// A service node's own VPN IP is a valid routed host, not a P2P client.
		// Older senders may still request it: ignore that request without
		// tearing down the authenticated mesh connection carrying host traffic.
		if m.To == s.cfg.gateway() {
			if m.Prewarm && m.Peer.IP != n.IP && m.Peer.IP != n.Pool.Addr() && m.Peer.IP != lastIP(n.Pool) {
				s.matchWarmPeer(m.Peer, n.ID)
			}
			return nil
		}
		if !s.cfg.clientIPValid(m.To) {
			return errors.New("invalid mesh peer request ownership")
		}
		return s.grantPeer(m)
	case "grant":
		if !n.Pool.Contains(m.Peer.IP) || !s.cfg.clientIPValid(m.To) {
			return errors.New("invalid mesh peer grant ownership")
		}
		s.deliverPeerGrant(m)
		return nil
	default:
		return errors.New("unknown mesh control message")
	}
}

func (s *Server) revokePeers() {
	s.mu.Lock()
	var peers []*peer
	for _, p := range s.peers {
		if p.peerSession != nil {
			peers = append(peers, p)
		}
	}
	s.mu.Unlock()
	for _, p := range peers {
		s.sendPeerControl(p, peerMessage{Kind: "revoke"}, false)
	}
}

// Serialize authorization and revocation on the selected trusted channel. A
// broken auxiliary channel closes only that channel, preserving UDP relay.
func (s *Server) sendPeerControl(p *peer, msg peerMessage, grant bool) {
	p.controlMu.Lock()
	defer p.controlMu.Unlock()
	s.mu.Lock()
	ps := p.peerSession
	if ps == nil || !ps.ready || s.peers[p.ip] != p || p.accountRevoked.Load() || p.conn.Context().Err() != nil || (grant && (ps.id != msg.Session || !s.cfg.Live.Snapshot().AllowClientToClient)) {
		s.mu.Unlock()
		return
	}
	aux, st, c := ps.aux, ps.auxStream, ps.rendezvous
	s.mu.Unlock()
	if aux {
		if st == nil || c == nil {
			return
		}
		st.SetWriteDeadline(time.Now().Add(2 * time.Second))
		err := writeJSON(st, msg)
		st.SetWriteDeadline(time.Time{})
		if err != nil {
			c.CloseWithError(0, "auxiliary peer control write failed")
		}
		return
	}
	p.control.SetDeadline(time.Now().Add(2 * time.Second))
	err := writeJSON(p.control, msg)
	p.control.SetDeadline(time.Time{})
	if err != nil {
		p.conn.CloseWithError(0, "peer control write failed")
	}
}
func (s *Server) watchPeerPolicy(ctx context.Context) {
	for {
		live, changed := s.cfg.Live.Watch()
		if !live.AllowClientToClient {
			s.revokePeers()
			if s.mesh != nil {
				for _, n := range s.cfg.Mesh.Members {
					if n.ID != s.cfg.Mesh.ID {
						s.mesh.message(n.ID, peerMessage{Kind: "revoke", Peer: peerDescriptor{IP: s.cfg.gateway()}})
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}
