//go:build linux

package vpn

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"runtime"
)

// prepareTCPGRO handles the common, already ordered IPv4/TCP receive burst.
// Other traffic and malformed packets remain with the maintained general GRO
// implementation. Preflight the complete burst before modifying workspace or
// writing anything: falling back must never deliver a packet twice.
func prepareTCPGRO(packets, workspace [][]byte) (int, bool) {
	if len(packets) < 2 || len(packets) > reliableBatchPackets || len(workspace) < len(packets) {
		return 0, false
	}
	var headers [reliableBatchPackets]int
	for i, p := range packets {
		if len(p) < 40 || len(p) > 1500 || p[0] != 0x45 || p[9] != 6 ||
			int(binary.BigEndian.Uint16(p[2:4])) != len(p) || binary.BigEndian.Uint16(p[6:8])&0xbfff != 0 || p[32]&15 != 0 ||
			p[33]&^byte(0x08) != 0x10 { // ACK, optionally PSH; no SYN/FIN/URG/ECN
			return 0, false
		}
		h := 20 + int(p[32]>>4)*4
		if h < 40 || h >= len(p) {
			return 0, false
		}
		headers[i] = h
		if i > 0 {
			previous := packets[i-1]
			if !bytes.Equal(p[12:24], previous[12:24]) ||
				binary.BigEndian.Uint32(p[24:28]) != binary.BigEndian.Uint32(previous[24:28])+uint32(len(previous)-headers[i-1]) {
				return 0, false
			}
		}
	}
	var ends [reliableBatchPackets]int
	var lengths [reliableBatchPackets]int
	groups := 0
	for first := 0; first < len(packets); {
		base, h := packets[first], headers[first]
		segment := len(base) - h
		last := first + 1
		for base[33]&0x08 == 0 && last < len(packets) {
			p := packets[last]
			if headers[last] != h || len(p)-h > segment || p[1] != base[1] || p[6] != base[6] || p[8] != base[8] ||
				!bytes.Equal(p[28:33], base[28:33]) || !bytes.Equal(p[34:36], base[34:36]) ||
				!bytes.Equal(p[38:h], base[38:h]) {
				break
			}
			last++
			if p[33]&0x08 != 0 || len(p)-h < segment {
				break
			}
		}
		length := h
		for _, p := range packets[first:last] {
			length += len(p) - h
		}
		if cap(workspace[groups]) < 10+length {
			return 0, false
		}
		ends[groups], lengths[groups] = last, length
		groups++
		first = last
	}
	// Timestamp and PSH boundaries may leave only singleton groups.
	// Deliver them with zeroed virtio headers instead of attempting
	// two more GRO passes. Validate all checksums before any output.
	for _, p := range packets {
		if groFold(groSum(p[:20], 0)) != 0xffff || groFold(groSum(p[20:], groPseudoSum(p, len(p)-20))) != 0xffff {
			return 0, false
		}
	}
	for group, first := 0, 0; group < groups; group++ {
		last, h := ends[group], headers[first]
		length := lengths[group]
		out := workspace[group][:10+length]
		clear(out[:10])
		copy(out[10:10+h], packets[first][:h])
		at := 10 + h
		for _, p := range packets[first:last] {
			at += copy(out[at:], p[h:])
		}
		if last-first > 1 {
			ip := out[10:]
			binary.BigEndian.PutUint16(ip[2:4], uint16(length))
			ip[10], ip[11] = 0, 0
			binary.BigEndian.PutUint16(ip[10:12], ^groFold(groSum(ip[:20], 0)))
			ip[33] = packets[last-1][33]
			binary.BigEndian.PutUint16(ip[36:38], groFold(groPseudoSum(ip, length-20)))
			out[0], out[1] = 1, 1 // NEEDS_CSUM, TCPv4; native-endian virtio fields
			binary.NativeEndian.PutUint16(out[2:4], uint16(h))
			binary.NativeEndian.PutUint16(out[4:6], uint16(len(packets[first])-h))
			binary.NativeEndian.PutUint16(out[6:8], 20)
			binary.NativeEndian.PutUint16(out[8:10], 16)
		}
		workspace[group] = out
		first = last
	}
	return groups, true
}

// Add four network-order words at a time with end-around carry. Fold to 32
// bits only once, including the odd-byte tail; no input checksum is skipped.
func groSum(p []byte, sum uint32) uint32 {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		return groSumLittleEndian(p, sum)
	}
	acc := uint64(sum)
	var carry uint64
	for len(p) >= 32 {
		acc, carry = bits.Add64(acc, binary.BigEndian.Uint64(p[:8]), 0)
		acc, carry = bits.Add64(acc, binary.BigEndian.Uint64(p[8:16]), carry)
		acc, carry = bits.Add64(acc, binary.BigEndian.Uint64(p[16:24]), carry)
		acc, carry = bits.Add64(acc, binary.BigEndian.Uint64(p[24:32]), carry)
		acc += carry
		p = p[32:]
	}
	for len(p) >= 8 {
		acc, carry = bits.Add64(acc, binary.BigEndian.Uint64(p[:8]), 0)
		acc += carry
		p = p[8:]
	}
	var tail uint64
	for len(p) >= 2 {
		tail += uint64(binary.BigEndian.Uint16(p[:2]))
		p = p[2:]
	}
	if len(p) != 0 {
		tail += uint64(p[0]) << 8
	}
	acc, carry = bits.Add64(acc, tail, 0)
	acc += carry
	folded := uint64(uint32(acc)) + uint64(uint32(acc>>32))
	return uint32(folded) + uint32(folded>>32)
}
func groFold(sum uint32) uint16 {
	sum = sum>>16 + sum&0xffff
	return uint16(sum>>16 + sum&0xffff)
}
func groPseudoSum(p []byte, length int) uint32 {
	return groSum(p[12:20], uint32(6+length))
}

// A one's-complement sum is byte-order invariant up to its final byte swap.
// Keep little-endian CPUs' wide loads native and swap only the folded result,
// instead of swapping every 64-bit word. The initial pseudo-header contribution
// and odd-byte tail remain part of the same authenticated packet checksum.
func groSumLittleEndian(p []byte, sum uint32) uint32 {
	acc := uint64(bits.ReverseBytes16(groFold(sum)))
	var carry uint64
	for len(p) >= 32 {
		acc, carry = bits.Add64(acc, binary.LittleEndian.Uint64(p[:8]), 0)
		acc, carry = bits.Add64(acc, binary.LittleEndian.Uint64(p[8:16]), carry)
		acc, carry = bits.Add64(acc, binary.LittleEndian.Uint64(p[16:24]), carry)
		acc, carry = bits.Add64(acc, binary.LittleEndian.Uint64(p[24:32]), carry)
		acc += carry
		p = p[32:]
	}
	for len(p) >= 8 {
		acc, carry = bits.Add64(acc, binary.LittleEndian.Uint64(p[:8]), 0)
		acc += carry
		p = p[8:]
	}
	var tail uint64
	for len(p) >= 2 {
		tail += uint64(binary.LittleEndian.Uint16(p[:2]))
		p = p[2:]
	}
	if len(p) != 0 {
		tail += uint64(p[0])
	}
	acc, carry = bits.Add64(acc, tail, 0)
	acc += carry
	folded := uint64(uint32(acc)) + uint64(uint32(acc>>32))
	return uint32(bits.ReverseBytes16(groFold(uint32(folded) + uint32(folded>>32))))
}

// Two concurrent downloads commonly arrive in alternating order after
// fair relay scheduling. Group views, not payloads, and preserve sequence
// within each flow. Both runs must pass the full GRO preflight before
// either one can be written. No extra waiting or cross-batch state.
func prepareInterleavedGRO(packets, workspace [][]byte) (int, bool) {
	if len(packets) < 4 || len(packets) > reliableBatchPackets || len(workspace) < len(packets) {
		return 0, false
	}
	var a, b [reliableBatchPackets][]byte
	na, nb := 0, 0
	for _, p := range packets {
		if len(p) < 40 || p[0] != 0x45 || p[9] != 6 {
			return 0, false
		}
		if na == 0 || bytes.Equal(p[12:24], a[0][12:24]) {
			a[na] = p
			na++
		} else if nb == 0 || bytes.Equal(p[12:24], b[0][12:24]) {
			b[nb] = p
			nb++
		} else {
			return 0, false
		}
	}
	if na < 2 || nb < 2 {
		return 0, false
	}
	left, ok := prepareTCPGRO(a[:na], workspace)
	if !ok {
		return 0, false
	}
	right, ok := prepareTCPGRO(b[:nb], workspace[left:])
	if !ok {
		return 0, false
	}
	return left + right, true
}
