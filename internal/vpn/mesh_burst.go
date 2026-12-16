package vpn

import (
	"encoding/binary"
	"sync/atomic"
	"time"
)

// Same per-link writer for originals and retries. Only authenticated peers
// that negotiated this extension may ask for missing batch sequences.
const meshGapType = 5
const meshHistorySize = 128

type meshGap struct{ first, last uint64 }
type meshHistoryFrame struct {
	when time.Time
	seq  uint64
	data []byte
}
type meshHistory struct {
	cache    [meshHistorySize]meshHistoryFrame
	requests chan meshGap
	pending  meshGap
	last     time.Time
}

func (h *meshHistory) remember(seq uint64, frame []byte, offset int, now time.Time) {
	slot := &h.cache[seq%meshHistorySize]
	slot.when, slot.seq = now, seq
	if slot.data == nil {
		slot.data = make([]byte, 0, meshSmallMax)
	}
	slot.data = append(slot.data[:0], frame[:meshSmallHeader]...)
	slot.data[1] = 0
	slot.data = append(slot.data, frame[offset:]...)
}

func (h *meshHistory) request(b []byte) {
	if len(b) != 17 {
		return
	}
	first, last := binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint64(b[9:])
	if first == 0 || last < first || last-first >= 64 || last == ^uint64(0) {
		return
	}
	select {
	case h.requests <- meshGap{first, last}:
	default:
	}
}

// Drain a long hole faster than it grows, without a separate timer.
// Reserve room for fresh traffic and never spend a second datagram on
// an isolated loss or while the writer has a backlog.
// Recheck access and routes at resend time. Entries are single-use and
// expire even when the link is quiet or the congestion window is closed.
func (h *meshHistory) retry(l *overlayLink, now time.Time) {
	if !h.busy() || len(l.queue) > 2 || now.Sub(h.last) < 5*time.Millisecond || !repairRoom(l.meshQUIC) {
		return
	}
	if h.pending.first == 0 || h.pending.first > h.pending.last {
		select {
		case h.pending = <-h.requests:
		default:
			return
		}
	}
	budget := 1
	if h.pending.last-h.pending.first >= 3 && len(l.queue) == 0 && l.meshQUIC.inflight.Load()+4800 < l.meshQUIC.cwnd.Load() {
		budget = 2
	}
	for h.pending.first <= h.pending.last {
		seq := h.pending.first
		h.pending.first++
		slot := &h.cache[seq%meshHistorySize]
		if slot.seq != seq || now.Sub(slot.when) > time.Second {
			continue
		}
		if !meshStillAllowed(l, slot.data[meshSmallHeader:]) {
			slot.seq = 0
			continue
		}
		h.last = now
		if l.conn.SendDatagram(slot.data) == nil {
			slot.seq = 0
			l.meshQUIC.gapRetries.Add(1)
			budget--
			if budget > 0 && len(l.queue) == 0 && repairRoom(l.meshQUIC) {
				continue
			}
		}
		return
	}
}

func meshStillAllowed(l *overlayLink, b []byte) bool {
	if l.allow == nil {
		return true
	}
	for len(b) > 0 {
		n := int(binary.BigEndian.Uint16(b[2:]))
		if !l.allow(b[:n:n]) {
			return false
		}
		b = b[n:]
	}
	return true
}

// Wait for two newer frames before requesting a hole, allowing normal
// reordering and the previous-batch copy to resolve it without feedback.
func (w *meshSmallWindow) feedback(l *overlayLink) {
	if w.high < 3 {
		return
	}
	end := w.high - 2
	if end <= w.checked {
		return
	}
	start := w.checked + 1
	if end-start >= 64 {
		start = end - 63
	}
	for start <= end && w.seen[start%256] == start {
		start++
	}
	w.checked = end
	if start > end {
		return
	}
	last := start
	for last < end && w.seen[(last+1)%256] != last+1 {
		last++
	}
	w.checked = last
	b := make([]byte, 17)
	b[0] = meshGapType
	binary.BigEndian.PutUint64(b[1:], start)
	binary.BigEndian.PutUint64(b[9:], last)
	select {
	case l.probes <- b:
		l.meshQUIC.gapRequests.Add(1)
	default:
	}
}

// A hint only: collisions may cause an early flush, never a policy
// decision. Compare both addresses and ports, without inspecting payload.
type meshSmallSchedule struct {
	wake      chan struct{}
	recent    [256]atomic.Uint64
	lastFlush atomic.Int64
	bulk      [256]atomic.Uint64
}

func meshSmallKey(p []byte, reverse bool) uint32 {
	a, b := binary.BigEndian.Uint32(p[12:]), binary.BigEndian.Uint32(p[16:])
	x, y := binary.BigEndian.Uint16(p[20:]), binary.BigEndian.Uint16(p[22:])
	if reverse {
		a, b, x, y = b, a, y, x
	}
	k := (a*0x9e3779b1 ^ b*0x85ebca77 ^ uint32(x)<<16 ^ uint32(y)) * 0x9e3779b1
	return k ^ (k >> 16)
}
func (s *meshSmallSchedule) received(p []byte, now time.Time) {
	k := meshSmallKey(p, true)
	v := uint64(k)<<32 | uint64(uint32(now.UnixMicro()))
	old := s.recent[k%256].Swap(v)
	if old != 0 && uint32(old>>32) == k && uint32(v)-uint32(old) < 30000 {
		s.bulk[k%256].Store(v)
	}
}
func (s *meshSmallSchedule) urgent(p []byte, now time.Time) bool {
	if !meshSmallUDP(p) {
		return true
	}
	if p[1]>>2 == 46 || p[1]>>2 == 40 {
		return true
	}
	k := meshSmallKey(p, false)
	v := s.recent[k%256].Load()
	if v == 0 || uint32(v>>32) != k || uint32(now.UnixMicro())-uint32(v) > 1500 {
		return false
	}
	// A bidirectional bulk flow often looks like a fast reply.
	if b := s.bulk[k%256].Load(); b != 0 && uint32(b>>32) == k && uint32(now.UnixMicro())-uint32(b) < 100000 {
		return false
	}
	last := s.lastFlush.Load()
	return now.UnixNano()-last >= 80e6 && s.lastFlush.CompareAndSwap(last, now.UnixNano())
}
func meshSmallDelay(rtt uint64, transit bool) time.Duration {
	if rtt == 0 {
		rtt = 50000
	}
	delay := 9*time.Millisecond + time.Duration(min(rtt, 50000))*time.Microsecond/25
	if transit {
		delay = min(delay, 9500*time.Microsecond)
	}
	return delay
}

func (h *meshHistory) busy() bool {
	return len(h.requests) != 0 || h.pending.first != 0 && h.pending.first <= h.pending.last
}
