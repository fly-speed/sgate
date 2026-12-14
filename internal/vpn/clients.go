package vpn

import (
	"net"
	"net/netip"
	"sort"
)

type ClientTraffic struct {
	TX      uint64 `json:"tx_ip_bytes"`
	RX      uint64 `json:"rx_ip_bytes"`
	NoiseTX uint64 `json:"noise_tx_bytes"`
	NoiseRX uint64 `json:"noise_rx_bytes"`
}

// ClientSnapshot contains authenticated session metadata and traffic. PublicIP is the
// source address observed by the server, which may be a NAT or relay address.
type ClientSnapshot struct {
	Generation    string        `json:"generation"`
	Stats         ClientTraffic `json:"stats"`
	PublicIP      string        `json:"public_ip"`
	RemoteAddress string        `json:"remote_address"`
	VPNIP         string        `json:"vpn_ip"`
	Transport     string        `json:"transport"`
}

func (s *Server) Clients() []ClientSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	clients := make([]ClientSnapshot, 0, len(s.peers))
	for ip, p := range s.peers {
		if p.conn.Context().Err() != nil {
			continue
		}
		remote := p.conn.RemoteAddr().String()
		host, _, err := net.SplitHostPort(remote)
		if err != nil {
			host = remote
		}
		if parsed, e := netip.ParseAddr(host); e == nil {
			host = parsed.Unmap().String()
		}
		transport := clientTransport(p)
		clients = append(clients, ClientSnapshot{
			Generation: p.trafficGeneration,
			Stats: ClientTraffic{
				TX: p.trafficTX.Load(), RX: p.trafficRX.Load(),
				NoiseTX: p.noiseTX.Load(), NoiseRX: p.noiseRX.Load(),
			},
			PublicIP: host, RemoteAddress: remote, VPNIP: ip.String(), Transport: transport,
		})
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].VPNIP < clients[j].VPNIP })
	return clients
}

func clientTransport(p *peer) string {
	transport := "quic"
	if _, ok := p.conn.(*udpConnection); ok {
		transport = "udp"
	}
	if conn, ok := p.conn.(*recordConnection); ok {
		transport = "tcp"
		if _, ok := conn.raw.(*websocketConn); ok {
			transport = "wss"
		}
	}
	return transport
}

// Keep account names and disconnect IDs out of general health snapshots.
type OnlineClient struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	VPNIP       netip.Addr `json:"vpn_ip"`
	Remote      string     `json:"remote"`
	Transport   string     `json:"transport"`
	ConnectedAt string     `json:"connected_at"`
}

func (s *Server) OnlineClients() []OnlineClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := make([]OnlineClient, 0, len(s.peers))
	for ip, p := range s.peers {
		if p.onlineID == "" || p.conn.Context().Err() != nil {
			continue
		}
		rows = append(rows, OnlineClient{ID: p.onlineID, Username: p.account, VPNIP: ip, Remote: p.conn.RemoteAddr().String(), Transport: clientTransport(p), ConnectedAt: p.trafficGeneration})
	}
	return rows
}

func (s *Server) DisconnectClient(id string) bool {
	if id == "" {
		return false
	}
	s.mu.Lock()
	for ip, p := range s.peers {
		if p.onlineID != id || p.conn.Context().Err() != nil {
			continue
		}
		p.accountRevoked.Store(true)
		delete(s.peers, ip)
		s.mu.Unlock()
		p.conn.CloseWithError(0, "VPN session closed by administrator")
		return true
	}
	s.mu.Unlock()
	return false
}
