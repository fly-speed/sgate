package vpn

import (
	"errors"
	"time"
)

// Every signal travels inside an authenticated VPN/auxiliary/mesh stream. The
// server replaces the source descriptor, checks ownership and targets a current
// session. ICE passwords and TURN credentials never appear in status or logs.
type peerSignal struct {
	Kind             string `json:"kind"`
	Generation       string `json:"generation,omitempty"`
	RemoteGeneration string `json:"remote_generation,omitempty"`
	Ufrag            string `json:"ufrag,omitempty"`
	Password         string `json:"password,omitempty"`
	Candidate        string `json:"candidate,omitempty"`
	Serial           uint64 `json:"serial,omitempty"`
}

func validPeerSignal(v *peerSignal) bool {
	if v == nil {
		return false
	}
	switch v.Kind {
	case "offer", "answer":
		return v.Serial > 0 && len(v.Generation) == 32 && len(v.Ufrag) >= 4 && len(v.Ufrag) <= 256 && len(v.Password) >= 22 && len(v.Password) <= 256 && len(v.RemoteGeneration) <= 32
	case "candidate":
		return v.Serial > 0 && len(v.Generation) == 32 && len(v.RemoteGeneration) <= 32 && len(v.Candidate) > 0 && len(v.Candidate) <= 1024
	default:
		return false
	}
}
func (s *Server) routePeerSignal(p *peer, msg peerMessage) error {
	if !validPeerSignal(msg.Signal) {
		return errors.New("invalid peer signal")
	}
	s.mu.Lock()
	d, ok := s.descriptorLocked(p)
	if !ok || p.peerSession == nil {
		s.mu.Unlock()
		return nil
	}
	if time.Since(p.peerSession.lastSignal) >= time.Second {
		p.peerSession.lastSignal = time.Now()
		p.peerSession.signals = 0
	}
	limited := p.peerSession.signals >= 256
	p.peerSession.signals++
	s.mu.Unlock()
	if !ok || limited || !s.cfg.Live.Snapshot().AllowClientToClient {
		return nil
	}
	msg.Peer = d
	msg.Kind = "signal"
	if s.cfg.clientIPValid(msg.To) {
		s.deliverPeerSignal(msg)
		return nil
	}
	if s.mesh != nil {
		n, exists := s.cfg.Mesh.owner(msg.To)
		if exists && n.Pool.Contains(msg.To) {
			s.mesh.message(n.ID, msg)
		}
	}
	return nil
}
func (s *Server) deliverPeerSignal(msg peerMessage) {
	if !validPeerSignal(msg.Signal) || !s.cfg.Live.Snapshot().AllowClientToClient {
		return
	}
	s.mu.Lock()
	p := s.peers[msg.To]
	valid := p != nil && p.peerSession != nil && p.peerSession.id == msg.Session && !p.accountRevoked.Load()
	s.mu.Unlock()
	if valid {
		s.sendPeerControl(p, msg, true)
	}
}
