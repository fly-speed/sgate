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
	if len(packets) > reliableBatchPackets {
		return packets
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
	if p[h+13] != 0x10 {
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
			if !meshACKBatchable(p.data[:p.n]) {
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
