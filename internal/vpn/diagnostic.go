package vpn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	diagnosticCount = 5
	diagnosticMagic = "SGTRACE1"
	diagnosticSize  = 52 + 16*4 // IPv4, ICMP, magic, 128-bit nonce, recorded VPN hops
)

type DiagnosticSample struct {
	Path     string       `json:"path"`
	Protocol string       `json:"protocol"`
	RTT      *float64     `json:"rtt_ms"`
	Hops     []netip.Addr `json:"hops,omitempty"`
}
type DiagnosticResult struct {
	Gateway  string             `json:"gateway"`
	Source   netip.Addr         `json:"source"`
	Target   netip.Addr         `json:"target"`
	Samples  []DiagnosticSample `json:"samples"`
	Received int                `json:"received"`
	Peer     *PeerPathSnapshot  `json:"peer,omitempty"`
}
type diagnosticSession struct {
	gateway   string
	p         *peer
	network   netip.Prefix
	bypass    []netip.Prefix
	transport string
	pending   atomic.Pointer[diagnosticRun]
}
type diagnosticRun struct {
	source, target netip.Addr
	nonce          [16]byte
	replies        chan diagnosticReply
}
type diagnosticReply struct {
	seq  int
	at   time.Time
	hops []netip.Addr
}

func diagnosticChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}
func (r *diagnosticRun) request(seq int) []byte {
	b := make([]byte, diagnosticSize)
	b[0], b[8], b[9], b[20] = 0x45, 64, 1, 8
	binary.BigEndian.PutUint16(b[2:], diagnosticSize)
	copy(b[12:], r.source.AsSlice())
	copy(b[16:], r.target.AsSlice())
	binary.BigEndian.PutUint16(b[10:], diagnosticChecksum(b[:20]))
	copy(b[24:], r.nonce[:2])
	binary.BigEndian.PutUint16(b[26:], uint16(seq))
	copy(b[28:], diagnosticMagic)
	copy(b[36:], r.nonce[:])
	binary.BigEndian.PutUint16(b[22:], diagnosticChecksum(b[20:]))
	return b
}

func diagnosticEcho(b []byte, kind byte) bool {
	return len(b) == diagnosticSize && b[0] == 0x45 && b[9] == 1 && b[20] == kind && b[21] == 0 && binary.BigEndian.Uint16(b[6:])&0x3fff == 0 && string(b[28:36]) == diagnosticMagic && diagnosticChecksum(b[20:]) == 0
}

// Only stamp explicitly marked echo requests after normal source and forwarding
// checks. The original receive buffer may be borrowed by another consumer.
func recordDiagnosticHop(b []byte, ip netip.Addr) []byte {
	if !diagnosticEcho(b, 8) {
		return b
	}
	for i := 52; i < len(b); i += 4 {
		if binary.BigEndian.Uint32(b[i:]) != 0 {
			continue
		}
		out := append([]byte(nil), b...)
		copy(out[i:], ip.AsSlice())
		out[22], out[23] = 0, 0
		binary.BigEndian.PutUint16(out[22:], diagnosticChecksum(out[20:]))
		return out
	}
	return b
}
func (s *Stats) diagnosticReply(b []byte) bool {
	if len(b) != diagnosticSize || b[9] != 1 {
		return false
	}
	d := s.diagnostic.Load()
	if d == nil {
		return false
	}
	r := d.pending.Load()
	if r == nil || !diagnosticEcho(b, 0) || [16]byte(b[36:52]) != r.nonce || [4]byte(b[12:16]) != r.target.As4() || [4]byte(b[16:20]) != r.source.As4() {
		return false
	}
	seq := int(binary.BigEndian.Uint16(b[26:]))
	if seq >= diagnosticCount {
		return false
	}
	reply := diagnosticReply{seq: seq, at: time.Now()}
	for i := 52; i < len(b); i += 4 {
		ip := netip.AddrFrom4([4]byte(b[i : i+4]))
		if ip.IsUnspecified() || !d.network.Contains(ip) {
			break
		}
		reply.hops = append(reply.hops, ip)
	}
	select {
	case r.replies <- reply:
	default:
	}
	return true
}

var ErrDiagnosticOffline = errors.New("请先连接 VPN")

// Diagnose uses the live VPN data path without raw sockets or host commands.
func (s *Stats) Diagnose(ctx context.Context, target string) (DiagnosticResult, error) {
	var result DiagnosticResult
	d := s.diagnostic.Load()
	if d == nil {
		return result, ErrDiagnosticOffline
	}
	ip, err := netip.ParseAddr(target)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !d.network.Contains(ip) || ip == d.network.Addr() || ip == lastIP(d.network) || ip == d.p.ip || whitelisted(d.bypass, ip) {
		return result, errors.New("请填写当前 VPN 网段内的其他单播 IPv4 地址，不能使用直连白名单地址")
	}
	r := &diagnosticRun{source: d.p.ip, target: ip, replies: make(chan diagnosticReply, diagnosticCount)}
	if _, err = rand.Read(r.nonce[:]); err != nil {
		return result, err
	}
	if !d.pending.CompareAndSwap(nil, r) {
		return result, errors.New("已有 VPN 诊断正在进行")
	}
	defer d.pending.Store(nil)
	result.Source, result.Target, result.Gateway = r.source, r.target, d.gateway
	var sent [diagnosticCount]time.Time
	timer := time.NewTimer(0)
	defer timer.Stop()
probeLoop:
	for result.Received < diagnosticCount {
		select {
		case <-ctx.Done():
			return DiagnosticResult{}, ctx.Err()
		case <-d.p.conn.Context().Done():
			return DiagnosticResult{}, ErrDiagnosticOffline
		case <-timer.C:
			seq := len(result.Samples)
			if seq == diagnosticCount {
				break probeLoop
			}
			b := r.request(seq)
			sent[seq] = time.Now()
			sample := d.sendProbe(ip, b, s)
			result.Samples = append(result.Samples, sample)
			if seq+1 == diagnosticCount {
				timer.Reset(2 * time.Second)
			} else {
				timer.Reset(500 * time.Millisecond)
			}
		case reply := <-r.replies:
			if reply.seq >= len(result.Samples) {
				continue
			}
			sample := &result.Samples[reply.seq]
			if sample.RTT != nil || reply.at.Before(sent[reply.seq]) {
				continue
			}
			ms := float64(reply.at.Sub(sent[reply.seq])) / float64(time.Millisecond)
			sample.RTT = &ms
			if sample.Path == "relay" {
				sample.Hops = reply.hops
			}
			result.Received++
		}
	}
	if s.diagnostic.Load() != d || d.p.conn.Context().Err() != nil {
		return DiagnosticResult{}, ErrDiagnosticOffline
	}
	if v, ok := s.peerPaths.Load(ip.String()); ok {
		path := v.(PeerPathSnapshot)
		result.Peer = &path
	}
	return result, nil
}

func (d *diagnosticSession) sendProbe(ip netip.Addr, b []byte, stats *Stats) DiagnosticSample {
	m := d.p.direct
	if m == nil || !m.send(b) {
		d.p.enqueue(b, stats)
		return DiagnosticSample{Path: "relay", Protocol: d.transport}
	}
	// ICMP uses the datagram lane even when TCP uses a reliable stream.
	sample := DiagnosticSample{Path: "direct"}
	m.mu.Lock()
	defer m.mu.Unlock()
	if peer := m.peers[ip]; peer != nil && peer.link != nil {
		sample.Protocol = "quic-datagram"
		if pipe := peer.link.packetPipe; pipe != nil && pipe.udp != nil {
			sample.Protocol = "dtls-udp"
		}
		if peer.ice != nil {
			if pair := peer.ice.selected.Load(); pair != nil && pair.Kind == "turn" {
				sample.Path = "turn"
			}
		}
	}
	return sample
}
