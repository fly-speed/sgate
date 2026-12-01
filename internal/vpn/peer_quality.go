package vpn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/pion/ice/v4"
)

const pathProbeSize = 20 + 4 + 1 + 8 + 32

type probeMeasurement struct {
	at       time.Time
	sequence uint64
}
type pathMeasurements struct {
	RTT     time.Duration
	Loss    float64
	Samples int
	pending probeMeasurement
}
type peerQuality struct {
	nativeTCP                     bool
	tcpUseRelay                   bool
	tcpBetter                     int
	tcpChanged                    time.Time
	direct, relay                 pathMeasurements
	useRelay                      bool
	better                        int
	selectedDirect, selectedRelay int
	changed                       time.Time
	key                           []byte
}

func (p *pathMeasurements) finish(now time.Time, success bool) {
	if p.pending.sequence == 0 {
		return
	}
	loss := 1.0
	if success {
		loss = 0
		rtt := now.Sub(p.pending.at)
		if p.RTT == 0 {
			p.RTT = rtt
		} else {
			p.RTT = (p.RTT*3 + rtt) / 4
		}
	}
	if p.Samples == 0 {
		p.Loss = loss
	} else {
		p.Loss = p.Loss*.75 + loss*.25
	}
	p.Samples++
	p.pending = probeMeasurement{}
}
func (p pathMeasurements) score() time.Duration {
	rtt := p.RTT
	if rtt == 0 {
		rtt = 500 * time.Millisecond
	}
	return rtt + time.Duration(p.Loss*float64(800*time.Millisecond))
}
func (q *peerQuality) selectPath(now time.Time) {
	if q.direct.Samples < 3 || q.relay.Samples < 3 {
		return
	}
	// Timer ticks are not independent evidence. Require a fresh measurement
	// from both paths before counting another vote toward a route change.
	if q.direct.Samples <= q.selectedDirect || q.relay.Samples <= q.selectedRelay {
		return
	}
	q.selectedDirect, q.selectedRelay = q.direct.Samples, q.relay.Samples
	wantRelay := q.direct.score() > q.relay.score()*12/10+5*time.Millisecond
	if q.useRelay {
		wantRelay = !(q.direct.score()*12/10+5*time.Millisecond < q.relay.score())
	}
	qualityVote(wantRelay, &q.useRelay, &q.better, &q.changed, now)
	if !q.nativeTCP {
		q.tcpUseRelay = q.useRelay
		return
	}
	// Small probe latency is not bulk TCP capacity. Keep a healthy proven LAN
	// stream through ordinary queuing jitter, while UDP keeps latency-sensitive
	// selection. Severe sustained latency still selects relay for TCP too.
	tcpRelay := q.direct.score() > q.relay.score()*3+10*time.Millisecond
	if q.tcpUseRelay {
		tcpRelay = !(q.direct.score() < q.relay.score()*2+5*time.Millisecond)
	}
	qualityVote(tcpRelay, &q.tcpUseRelay, &q.tcpBetter, &q.tcpChanged, now)
}
func qualityVote(want bool, current *bool, votes *int, changed *time.Time, now time.Time) {
	if want == *current {
		*votes = 0
		return
	}
	*votes += 1
	if *votes >= 3 && now.Sub(*changed) >= 10*time.Second {
		*current = want
		*changed = now
		*votes = 0
	}
}

func isPathProbeIP(p []byte) bool {
	return len(p) == pathProbeSize && p[0] == 0x45 && p[9] == 253 && string(p[20:24]) == "SGPQ"
}
func makePathProbe(src, dst netip.Addr, sequence uint64, reply bool, key []byte) []byte {
	p := make([]byte, pathProbeSize)
	p[0] = 0x45
	p[8] = 64
	p[9] = 253
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	a, b := src.As4(), dst.As4()
	copy(p[12:16], a[:])
	copy(p[16:20], b[:])
	copy(p[20:24], "SGPQ")
	if reply {
		p[24] = 1
	}
	binary.BigEndian.PutUint64(p[25:33], sequence)
	mac := hmac.New(sha256.New, key)
	mac.Write(p[12:33])
	copy(p[33:], mac.Sum(nil))
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return p
}
func (m *peerClient) consumeRelayProbe(packet []byte) bool {
	if !isPathProbeIP(packet) {
		return false
	}
	src, dst, valid := ipv4(packet, m.c.MTU)
	if !valid || dst != m.ip {
		return true
	}
	m.mu.Lock()
	p := m.peers[src]
	if p == nil || p.link == nil || len(p.quality.key) != 32 || !time.Now().Before(p.expires) {
		m.mu.Unlock()
		return true
	}
	key := append([]byte(nil), p.quality.key...)
	mac := hmac.New(sha256.New, key)
	mac.Write(packet[12:33])
	valid = hmac.Equal(mac.Sum(nil), packet[33:])
	seq := binary.BigEndian.Uint64(packet[25:33])
	if valid && packet[24] == 1 && p.quality.relay.pending.sequence == seq {
		p.quality.relay.finish(time.Now(), true)
	}
	m.mu.Unlock()
	if valid && packet[24] == 0 && m.relaySend != nil {
		m.relaySend(makePathProbe(m.ip, src, seq, true, key))
	}
	return true
}
func (m *peerClient) directProbe(ip netip.Addr, l *overlayLink, b []byte) {
	if len(b) != 10 || b[0] != 3 {
		return
	}
	m.mu.Lock()
	p := m.peers[ip]
	valid := p != nil && p.link == l && time.Now().Before(p.expires)
	m.mu.Unlock()
	if !valid {
		return
	}
	seq := binary.BigEndian.Uint64(b[2:])
	if b[1] == 0 {
		reply := append([]byte(nil), b...)
		reply[1] = 1
		select {
		case l.probes <- reply:
		default:
		}
		return
	}
	if b[1] == 1 {
		m.mu.Lock()
		if p := m.peers[ip]; p != nil && p.link == l && p.quality.direct.pending.sequence == seq {
			p.quality.direct.finish(time.Now(), true)
		}
		m.mu.Unlock()
	}
}
func (m *peerClient) measureQuality(now time.Time) {
	type sample struct {
		l        *overlayLink
		ip       netip.Addr
		key      []byte
		sequence uint64
	}
	var samples []sample
	m.mu.Lock()
	for ip, p := range m.peers {
		if p.link == nil || !now.Before(p.expires) || len(p.quality.key) != 32 {
			continue
		}
		for _, v := range []*pathMeasurements{&p.quality.direct, &p.quality.relay} {
			if v.pending.sequence != 0 && now.Sub(v.pending.at) >= 3*time.Second {
				v.finish(now, false)
			}
		}
		p.quality.selectPath(now)
		unavailable := p.ice != nil && (ice.ConnectionState(p.ice.state.Load()) == ice.ConnectionStateDisconnected || ice.ConnectionState(p.ice.state.Load()) == ice.ConnectionStateFailed)
		if p.route != nil {
			p.route.useRelay.Store(p.quality.useRelay || unavailable)
			p.route.tcpUseRelay.Store(p.quality.tcpUseRelay || unavailable)
		}
		seq := m.probeSequence.Add(1)
		if p.quality.direct.pending.sequence == 0 && p.quality.relay.pending.sequence == 0 {
			p.quality.direct.pending = probeMeasurement{now, seq}
			p.quality.relay.pending = probeMeasurement{now, seq}
			samples = append(samples, sample{p.link, ip, append([]byte(nil), p.quality.key...), seq})
		}
		state := "direct"
		endpoint := p.link.conn.RemoteAddr().String()
		candidate := ""
		localType, remoteType := "", ""
		if p.ice != nil {
			if info := p.ice.selected.Load(); info != nil {
				state = info.Kind
				endpoint = info.Remote
				candidate = info.Local
				localType, remoteType = info.LocalType, info.RemoteType
			}
		}
		if p.quality.useRelay || unavailable {
			state = "relay"
		}
		tcpLanes := 0
		dataTransport := "quic-datagram"
		if p.link.packetPipe != nil {
			dataTransport = "quic-stream-tcp"
			tcpLanes = nativeTLSLanes(p.link.packetPipe.raw)
			if p.link.packetPipe.records != nil {
				tcpLanes = nativeTLSLanes(p.link.packetPipe.records.raw)
			}
			if nativeTLSLanes(p.link.packetPipe.raw) > 0 {
				dataTransport = "tls-tcp"
			}
			if p.link.packetPipe.udp != nil && !p.link.packetPipe.useRecords {
				dataTransport = "dtls-udp"
			}
		}
		dataEndpoint := ""
		dataLocalEndpoint := ""
		udpEndpoint, udpLocalEndpoint := "", ""
		udpBatchPackets := 0

		var udpBatches, udpPackets uint64
		if p.link.packetPipe != nil && p.link.packetPipe.udp != nil {

			udpBatches = p.link.packetPipe.udpTxBatches.Load()
			udpPackets = p.link.packetPipe.udpTxPackets.Load()
			udpBatchPackets = p.link.packetPipe.udpBatchPackets
			udpEndpoint = p.link.packetPipe.udp.RemoteAddr().String()
			udpLocalEndpoint = p.link.packetPipe.udp.LocalAddr().String()
		}
		if dataTransport == "tls-tcp" || dataTransport == "dtls-udp" {
			dataEndpoint = p.link.packetPipe.raw.RemoteAddr().String()
			dataLocalEndpoint = p.link.packetPipe.raw.LocalAddr().String()
		}
		tcpState := state
		if p.quality.nativeTCP {
			tcpState = "direct"
			if p.quality.tcpUseRelay || unavailable {
				tcpState = "relay"
			}
		}
		m.c.Stats.peerPaths.Store(ip.String(), PeerPathSnapshot{TCPDataLanes: tcpLanes, UDPDataBatches: udpBatches, UDPDataPackets: udpPackets, UDPDataBatchPackets: udpBatchPackets, UDPDataEndpoint: udpEndpoint, UDPDataLocalEndpoint: udpLocalEndpoint, LocalCandidateType: localType, RemoteCandidateType: remoteType, TCPState: tcpState, DataLocalEndpoint: dataLocalEndpoint, DataEndpoint: dataEndpoint, DataTransport: dataTransport, IP: ip.String(), State: state, Endpoint: endpoint, LocalCandidate: candidate, DirectRTTMS: float64(p.quality.direct.RTT) / float64(time.Millisecond), RelayRTTMS: float64(p.quality.relay.RTT) / float64(time.Millisecond), ProbeLoss: p.quality.direct.Loss})
	}
	m.mu.Unlock()
	for _, s := range samples {
		b := make([]byte, 10)
		b[0] = 3
		binary.BigEndian.PutUint64(b[2:], s.sequence)
		select {
		case s.l.probes <- b:
		default:
		}
		if m.relaySend != nil {
			m.relaySend(makePathProbe(m.ip, s.ip, s.sequence, false, s.key))
		}
	}
}
