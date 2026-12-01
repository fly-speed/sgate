package vpn

import "sort"

type PeerPathSnapshot struct {
	TCPDataLanes         int     `json:"tcp_data_lanes,omitempty"`
	UDPDataBatches       uint64  `json:"udp_data_batches,omitempty"`
	UDPDataPackets       uint64  `json:"udp_data_packets,omitempty"`
	UDPDataBatchPackets  int     `json:"udp_data_batch_packets,omitempty"`
	UDPDataEndpoint      string  `json:"udp_data_endpoint,omitempty"`
	UDPDataLocalEndpoint string  `json:"udp_data_local_endpoint,omitempty"`
	LocalCandidateType   string  `json:"local_candidate_type,omitempty"`
	RemoteCandidateType  string  `json:"remote_candidate_type,omitempty"`
	TCPState             string  `json:"tcp_state,omitempty"`
	IP                   string  `json:"ip"`
	State                string  `json:"state"`
	Endpoint             string  `json:"endpoint,omitempty"`
	Error                string  `json:"error,omitempty"`
	DataLocalEndpoint    string  `json:"data_local_endpoint,omitempty"`
	DataEndpoint         string  `json:"data_endpoint,omitempty"`
	DataTransport        string  `json:"data_transport,omitempty"`
	LocalCandidate       string  `json:"local_candidate,omitempty"`
	DirectRTTMS          float64 `json:"direct_rtt_ms"`
	RelayRTTMS           float64 `json:"relay_rtt_ms"`
	ProbeLoss            float64 `json:"probe_loss"`
}

func (s *Stats) PeerPaths() []PeerPathSnapshot {
	var out []PeerPathSnapshot
	s.peerPaths.Range(func(_, v any) bool { out = append(out, v.(PeerPathSnapshot)); return true })
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}
