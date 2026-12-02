package vpn

import "net/netip"

const assignmentChallengePrefix = paddingChallengePrefix + "address-v1:"

func requestedIP(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// The caller holds s.mu through allocation and insertion into s.peers. Only
// authenticated sessions reserve addresses; probes never consume a lease.
func (s *Server) allocateIPLocked(id string) netip.Addr {
	for ip, peer := range s.peers {
		if peer.id == id {
			return ip
		}
	}
	start := s.cfg.Network.Addr().Next().Next()
	if s.cfg.Mesh != nil {
		start = s.cfg.Mesh.local().Pool.Addr().Next()
	}
	end := lastIP(s.cfg.Network)
	if s.cfg.Mesh != nil {
		end = lastIP(s.cfg.Mesh.local().Pool)
	}
	for ip := start; ip.IsValid() && ip.Less(end); ip = ip.Next() {
		if s.cfg.clientIPValid(ip) && s.peers[ip] == nil {
			return ip
		}
	}
	return netip.Addr{}
}
