package vpn

import (
	"context"
	"encoding/binary"
	"time"
)

// Suppress only cumulative ACKs superseded later in the same bounded batch.
// No delay, allocation, payload/header rewriting, or cross-flow reordering is
// introduced. Duplicate ACK/SACK and window-only updates remain untouched.
// Fewer tiny QUIC DATAGRAMs also leave room for transport ACKs and heartbeats.
func coalesceMeshACKs(packets [][]byte) [][]byte {
	if len(packets) < 2 || len(packets) > reliableBatchPackets {
		return packets
	}
	// Two ACKs are common after a single GSO burst. Avoid the
	// quadratic fallback and preserve duplicate and recovery signals.
	if len(packets) == 2 {
		a, b := packets[0], packets[1]
		if meshACKBatchable(a) && meshACKBatchable(b) && sameMeshACKFlow(a, b) &&
			int32(meshACKNumber(b)-meshACKNumber(a)) > 0 {
			return packets[1:]
		}
		return packets
	}
	if n := advancingMeshACKs(packets); n != 0 {
		return packets[:n]
	}
	var skip [reliableBatchPackets]bool
	for i, p := range packets {
		if !meshACKBatchable(p) {
			continue
		}
		h := int(p[0]&15) * 4
		ack := binary.BigEndian.Uint32(p[h+8 : h+12])
		for j, q := range packets {
			if i == j || !sameMeshACKFlow(p, q) {
				continue
			}
			k := int(q[0]&15) * 4
			delta := int32(binary.BigEndian.Uint32(q[k+8:k+12]) - ack)
			// Preserve all duplicate confirmations (including SACK/window updates),
			// even if an advancing ACK also appears later in this batch.
			if delta == 0 {
				skip[i] = false
				break
			}
			if j > i && delta > 0 {
				skip[i] = true
			}
		}
	}
	out := packets[:0]
	for i, p := range packets {
		if !skip[i] {
			out = append(out, p)
		}
	}
	return out
}

// Most receive bursts contain one or two interleaved downloads. Keep
// only the final ACK of each strictly advancing flow, in arrival order.
// Do not touch the input until the entire batch is known to qualify.
func advancingMeshACKs(packets [][]byte) int {
	var last [2]int
	var first, prev [2]uint32
	flows := 0
	for i, p := range packets {
		if !meshACKBatchable(p) {
			return 0
		}
		h := int(p[0]&15) * 4
		ack := binary.BigEndian.Uint32(p[h+8:])
		j := 0
		for j < flows && !sameMeshACKFlow(p, packets[last[j]]) {
			j++
		}
		if j == flows {
			if flows == len(last) {
				return 0
			}
			first[j] = ack
			flows++
		} else if int32(ack-prev[j]) <= 0 || int32(ack-first[j]) <= 0 {
			return 0
		}
		last[j], prev[j] = i, ack
	}
	if flows == 2 && last[0] > last[1] {
		last[0], last[1] = last[1], last[0]
	}
	for i, idx := range last[:flows] {
		packets[i] = packets[idx]
	}
	return flows
}

func sameMeshACKFlow(p, q []byte) bool {
	if !tcpACKOnly(q) {
		return false
	}
	h, k := int(p[0]&15)*4, int(q[0]&15)*4
	return binary.BigEndian.Uint64(p[12:20]) == binary.BigEndian.Uint64(q[12:20]) &&
		binary.BigEndian.Uint32(p[h:h+4]) == binary.BigEndian.Uint32(q[k:k+4]) &&
		binary.BigEndian.Uint32(p[h+4:h+8]) == binary.BigEndian.Uint32(q[k+4:k+8]) && p[h+13] == q[k+13]
}

// Only a congested WAN mesh may briefly collect ordinary ACKs. Recovery
// signals, other traffic, and LAN/client paths never wait for a batch.
func meshACKBatchable(p []byte) bool {
	if !tcpACKOnly(p) {
		return false
	}
	h := int(p[0]&15) * 4
	if p[h+13] != 0x10 || binary.BigEndian.Uint16(p[h+14:]) == 0 {
		return false
	}
	for i := h + 20; i < len(p); {
		switch p[i] {
		case 0:
			return true
		case 1:
			i++
		case 8:
			if i+10 > len(p) || p[i+1] != 10 {
				return false
			}
			i += 10
		default:
			return false
		}
	}
	return true
}

func collectMeshACKBatch(ctx context.Context, queue <-chan *overlayPacket, owned []*overlayPacket, delay time.Duration, timer *time.Timer) int {
	n := 1
	wait := delay > 0 && meshACKBatchable(owned[0].data[:owned[0].n])
	if wait {
		timer.Reset(delay)
		defer timer.Stop()
	}
	for n < len(owned) {
		if !wait {
			select {
			case owned[n] = <-queue:
				n++
			default:
				return n
			}
			continue
		}
		select {
		case owned[n] = <-queue:
			p := owned[n]
			n++
			data := p.data[:p.n]
			if !meshACKBatchable(data) || p.transit {
				return n
			}
			// A short flow or a duplicate ACK must not sit behind a
			// bulk transfer's timer. Preserve both packets for recovery.
			prev := owned[n-2]
			last := prev.data[:prev.n]
			if !sameMeshACKFlow(last, data) || int32(meshACKNumber(data)-meshACKNumber(last)) <= 0 {
				return n
			}
		case <-timer.C:
			return n
		case <-ctx.Done():
			return n
		}
	}
	return n
}

// meshACKWindow is owned by the datagram writer. Only use the longer
// collection window during sustained inbound stream transfers. Keep the
// original short deadline for sparse traffic, startup and after idle gaps.
type meshACKWindow struct {
	start  time.Time
	rx     uint64
	bulk   bool
	recent [8]meshACKSample
}

func (w *meshACKWindow) delay(now time.Time, rtt time.Duration, rx uint64) time.Duration {
	elapsed := now.Sub(w.start)
	if elapsed >= 100*time.Millisecond {
		w.bulk = elapsed <= 200*time.Millisecond && rx >= w.rx && rx-w.rx >= uint64(elapsed.Microseconds())*3/4
		w.start, w.rx = now, rx
	}
	if w.bulk {
		return min(9*time.Millisecond, rtt/5)
	}
	return min(4*time.Millisecond, rtt/10)
}

// Called only for validated ACKs. Keep history bounded and local to the
// writer. A cache collision just disables the extra collection time.
type meshACKSample struct {
	key meshFlowKey
	ack uint32
	at  time.Time
}

func meshACKNumber(p []byte) uint32 {
	return binary.BigEndian.Uint32(p[int(p[0]&15)*4+8:])
}

func (w *meshACKWindow) flowDelay(now time.Time, rtt time.Duration, rx uint64, p []byte) time.Duration {
	delay := w.delay(now, rtt, rx)
	k := meshTCPKey(p)
	slot := &w.recent[(k[9]^k[11])%byte(len(w.recent))]
	old := *slot
	ack := meshACKNumber(p)
	*slot = meshACKSample{key: k, ack: ack, at: now}
	if !w.bulk {
		return delay
	}
	if old.key != k || now.Sub(old.at) > 100*time.Millisecond {
		return 0
	}
	advance := int32(ack - old.ack)
	if advance <= 0 {
		return 0
	}
	// Keep ACK clocking during startup and stalls. Only amortize timer
	// wakeups for a large, continuous transfer on a WAN.
	if advance >= 12<<10 {
		return min(15*time.Millisecond, rtt/3)
	}
	return delay
}
