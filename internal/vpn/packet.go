package vpn

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

func ipv4(packet []byte, mtu int) (netip.Addr, netip.Addr, bool) {
	if len(packet) < 20 || len(packet) > mtu || packet[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, false
	}
	ihl := int(packet[0]&15) * 4
	if ihl < 20 || ihl > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return netip.Addr{}, netip.Addr{}, false
	}
	var a, b [4]byte
	copy(a[:], packet[12:16])
	copy(b[:], packet[16:20])
	return netip.AddrFrom4(a), netip.AddrFrom4(b), true
}
func publicDestination(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("198.18.0.0/15").Contains(ip)
}

type assembly struct {
	created time.Time
	total   int
	chunks  [2][]byte
}
type reassembler struct {
	packets map[uint64]*assembly
	stats   *Stats
}

func (r *reassembler) discard(id uint64, expired bool) {
	delete(r.packets, id)
	if r.stats != nil {
		r.stats.drops.Add(1)
		if expired {
			r.stats.fragmentExpired.Add(1)
		} else {
			r.stats.fragmentEvicted.Add(1)
		}
	}
}

func (r *reassembler) push(data []byte, mtu int, now time.Time) ([]byte, error) {
	return r.pushPacket(data, mtu, now, false)
}

// pushBorrowed may return a view of a complete single-fragment datagram. The
// caller must finish synchronous delivery before releasing that datagram.
// Fragmented packets always retain independent storage across calls.
func (r *reassembler) pushBorrowed(data []byte, mtu int, now time.Time) ([]byte, error) {
	return r.pushPacket(data, mtu, now, true)
}

func (r *reassembler) pushPacket(data []byte, mtu int, now time.Time, borrow bool) ([]byte, error) {
	if len(data) < headerSize || data[0] != 1 || data[1] != 0 {
		return nil, errors.New("invalid VPN datagram")
	}
	id := binary.BigEndian.Uint64(data[2:10])
	total := int(binary.BigEndian.Uint16(data[10:12]))
	index, count := int(data[12]), int(data[13])
	expected := (total + fragmentPayload - 1) / fragmentPayload
	if total < 20 || total > mtu || count != expected || count < 1 || count > 2 || index >= count {
		return nil, errors.New("invalid VPN fragments")
	}
	size := fragmentPayload
	if index == count-1 {
		size = total - index*fragmentPayload
	}
	if len(data) != headerSize+size {
		return nil, errors.New("invalid VPN fragment length")
	}
	if count == 1 {
		if borrow {
			return data[headerSize:len(data):len(data)], nil
		}
		return append([]byte(nil), data[headerSize:]...), nil
	}
	if r.packets == nil {
		r.packets = make(map[uint64]*assembly)
	}
	for k, p := range r.packets {
		if now.Sub(p.created) > 2*time.Second {
			r.discard(k, true)
		}
	}
	p := r.packets[id]
	if p == nil {
		if len(r.packets) >= 64 {
			// A missing tail must not prevent unrelated complete packets from
			// entering for the remainder of the two-second timeout.
			var oldest uint64
			var created time.Time
			for id, entry := range r.packets {
				if created.IsZero() || entry.created.Before(created) || entry.created.Equal(created) && id < oldest {
					oldest = id
					created = entry.created
				}
			}
			r.discard(oldest, false)
		}
		p = &assembly{created: now, total: total}
		r.packets[id] = p
	}
	if p.total != total {
		return nil, errors.New("conflicting VPN fragments")
	}
	if p.chunks[index] != nil {
		return nil, nil
	}
	p.chunks[index] = append([]byte(nil), data[headerSize:]...)
	if p.chunks[0] == nil || p.chunks[1] == nil {
		return nil, nil
	}
	delete(r.packets, id)
	return append(p.chunks[0], p.chunks[1]...), nil
}
func fragments(packet []byte, id uint64, send func([]byte) error) error {
	return fragmentsBuffer(packet, id, send, nil)
}

// A non-nil workspace is only valid for writers that consume each fragment
// synchronously. The default helper preserves independently owned fragments.
func fragmentsBuffer(packet []byte, id uint64, send func([]byte) error, workspace []byte) error {
	count := (len(packet) + fragmentPayload - 1) / fragmentPayload
	for i := 0; i < count; i++ {
		part := packet[i*fragmentPayload : min(len(packet), (i+1)*fragmentPayload)]
		var d []byte
		if workspace == nil {
			d = make([]byte, headerSize+len(part))
		} else {
			if len(workspace) < headerSize+len(part) {
				return errors.New("short VPN fragment workspace")
			}
			d = workspace[:headerSize+len(part)]
			d[1] = 0
		}
		d[0] = 1
		binary.BigEndian.PutUint64(d[2:10], id)
		binary.BigEndian.PutUint16(d[10:12], uint16(len(packet)))
		d[12] = byte(i)
		d[13] = byte(count)
		copy(d[headerSize:], part)
		if err := send(d); err != nil {
			return err
		}
	}
	return nil
}
