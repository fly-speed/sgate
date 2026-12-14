package vpn

import (
	"net/netip"
	"time"
)

// The rendezvous server puts the observed address first. Never use a
// client-supplied LAN candidate to decide whether to initiate discovery.
func warmEligible(p *peer, d peerDescriptor) bool {
	return p.peerSession.prewarm && len(d.Candidates) > 0 && d.Candidates[0] == p.peerSession.rendezvous.RemoteAddr().String()
}

func (s *Server) warmDescriptorLocked(p *peer) (peerDescriptor, bool) {
	d, ok := s.descriptorLocked(p)
	return d, ok && warmEligible(p, d)
}

func samePeerExit(a, b peerDescriptor) bool {
	if len(a.Candidates) == 0 || len(b.Candidates) == 0 {
		return false
	}
	x, e := netip.ParseAddrPort(a.Candidates[0])
	y, f := netip.ParseAddrPort(b.Candidates[0])
	return e == nil && f == nil && x.Addr().Is4() && x.Addr() == y.Addr()
}

func (s *Server) prewarmPeers(d peerDescriptor) {
	if len(d.Candidates) == 0 {
		return
	}
	s.matchWarmPeer(d, "")
	if s.mesh == nil {
		return
	}
	// Older mesh nodes ignore requests addressed to their gateway. Share only
	// the observed endpoint and session identity, never LAN candidates or keys.
	hint := peerDescriptor{IP: d.IP, Session: d.Session, Candidates: d.Candidates[:1]}
	sent := 0
	for _, n := range s.cfg.Mesh.routingMembers() {
		if n.ID == s.cfg.Mesh.ID || !n.IP.Is4() {
			continue
		}
		if s.mesh.message(n.ID, peerMessage{Kind: "request", Prewarm: true, To: n.IP, Peer: hint}) {
			sent++
			if sent == 4 {
				break
			}
		}
	}
}

// Limit unsolicited negotiation to one match per receiving server and at
// most one invitation per existing client per idle interval. Normal traffic
// can always trigger discovery independently of these limits.
func (s *Server) matchWarmPeer(d peerDescriptor, origin string) {
	if !s.cfg.Live.Snapshot().AllowClientToClient || len(d.Session) != 64 {
		return
	}
	s.mu.Lock()
	var match peerDescriptor
	for _, p := range s.peers {
		ps := p.peerSession
		if p.ip == d.IP || ps == nil || !ps.prewarm || time.Since(ps.warmed) < 2*time.Minute {
			continue
		}
		candidate, ok := s.warmDescriptorLocked(p)
		if !ok || !samePeerExit(candidate, d) {
			continue
		}
		ps.warmed = time.Now()
		match = candidate
		break
	}
	s.mu.Unlock()
	if !match.IP.IsValid() {
		return
	}
	req := peerMessage{Kind: "request", Prewarm: true, To: d.IP, Session: d.Session, Peer: match}
	if origin != "" {
		s.mesh.message(origin, req)
		return
	}
	_ = s.grantPeer(req)
}
