package vpn

import (
	"context"
	"encoding/binary"
	"time"
)

// Independently negotiated QUIC DATAGRAM type. The sequence identifies
// the whole batch; an optional copy of the preceding batch comes first.
// Each IPv4 header already contains its length.
const (
	meshSmallType   = 4
	meshSmallMax    = 1080 // fits a 1200 byte QUIC packet, including its overhead
	meshSmallHeader = 10   // type, previous packet count, current sequence
)

func meshSmallUDP(p []byte) bool {
	return len(p) >= 28 && len(p) <= repairLimit && p[0] == 0x45 && p[9] == 17 &&
		binary.BigEndian.Uint16(p[6:])&0x3fff == 0 && int(binary.BigEndian.Uint16(p[2:])) == len(p) &&
		binary.BigEndian.Uint16(p[20:]) != 53 && binary.BigEndian.Uint16(p[22:]) != 53
}

type meshSmallSender struct {
	last, saved time.Time
	streak      int
	seq         uint64
	previous    [meshSmallMax]byte
	size, count int
	frame       [meshSmallMax]byte
}

// No hold for sparse traffic. Bound the wait by the first packet, never
// reschedule it on arrival. Interrupt on ACKs, DNS, probes or large packets.
func (s *meshSmallSender) collect(ctx context.Context, l *overlayLink, dst []*overlayPacket, timer *time.Timer) int {
	q := l.queue
	now := time.Now()
	if now.Sub(s.last) > 25*time.Millisecond {
		s.streak = 0
	}
	s.last = now
	s.streak = min(3, s.streak+1)
	delay := meshSmallDelay(l.meshQUIC.rtt.Load(), dst[0].transit)
	if s.streak < 3 || dst[0].urgent || len(q) >= 10 {
		return collectMeshACKBatch(ctx, q, dst, 0, nil)
	}
	// Discard a wake belonging to a previously drained queue. If the
	// queue is nonempty the wake may refer to a priority packet behind us.
	if len(q) == 0 {
		select {
		case <-l.schedule.wake:
			if len(q) > 0 {
				return collectMeshACKBatch(ctx, q, dst, 0, nil)
			}
		default:
		}
	}
	timer.Reset(delay)
	defer timer.Stop()
	// The producer only wakes us for priority traffic or a full batch.
	// Ordinary enqueues can proceed without running this goroutine.
	select {
	case <-timer.C:
	case <-l.schedule.wake:
	case <-ctx.Done():
	}
	return collectMeshACKBatch(ctx, q, dst, 0, nil)
}

func (s *meshSmallSender) send(l *overlayLink, packets [][]byte, now time.Time) (int, error) {
	n, size := 0, 0
	for _, p := range packets {
		if !meshSmallUDP(p) || size+len(p) > meshSmallMax-meshSmallHeader {
			break
		}
		n++
		size += len(p)
	}
	m := l.meshQUIC
	f := s.frame[:meshSmallHeader]
	s.seq++
	f[0], f[1] = meshSmallType, 0
	binary.BigEndian.PutUint64(f[2:], s.seq)
	// No extra wakeup or datagram for redundancy. Never displace new
	// payload, exceed the receive batch, or replay stale policy decisions.
	age := now.UnixNano() - m.lastLoss.Load()
	if s.size > 0 && (l.history == nil || !l.history.busy()) && age >= 0 && age < int64(3*time.Second) && now.Sub(s.saved) < 30*time.Millisecond &&
		n+s.count <= reliableBatchPackets && size+s.size <= cap(f)-len(f) && repairRoom(m) {
		prev := s.previous[:s.size]
		if l.history != nil {
			prev = l.history.cache[(s.seq-1)%meshHistorySize].data[meshSmallHeader:]
		}
		if meshStillAllowed(l, prev) {
			f[1] = byte(s.count)
			f = append(f, prev...)
		}
	}
	offset := len(f)
	for _, p := range packets[:n] {
		f = append(f, p...)
	}
	if err := l.conn.SendDatagram(f); err != nil {
		return n, err
	}
	m.smallFrames.Add(1)
	m.smallPackets.Add(uint64(n))
	if f[1] != 0 {
		m.repairSent.Add(1)
	}
	if l.history != nil {
		l.history.remember(s.seq, f, offset, now)
		l.history.retry(l, now)
		s.size = len(f) - offset
	} else {
		s.size = copy(s.previous[:], f[offset:])
	}
	s.count, s.saved = n, now
	return n, nil
}

type meshSmallWindow struct {
	high, checked uint64
	seen          [256]uint64
}

func (w *meshSmallWindow) accept(seq uint64) bool {
	if seq <= w.high && w.high-seq >= uint64(len(w.seen)) {
		return false
	}
	slot := &w.seen[seq%uint64(len(w.seen))]
	if *slot == seq {
		return false
	}
	w.high = max(w.high, seq)
	*slot = seq
	return true
}

// Validate the entire frame before committing any sequence or handing a
// borrowed packet to normal per-packet routing and source authorization.
func (w *meshSmallWindow) decode(f []byte, mtu int, dst [][]byte, m *meshQUICMetrics) ([][]byte, bool) {
	if len(f) < meshSmallHeader || len(f) > meshSmallMax || f[0] != meshSmallType {
		return nil, false
	}
	prev := int(f[1])
	seq := binary.BigEndian.Uint64(f[2:])
	if seq == 0 || seq == 1 && prev != 0 {
		return nil, false
	}
	for b := f[meshSmallHeader:]; len(b) > 0; {
		if len(b) < 4 || len(dst) >= reliableBatchPackets {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n > len(b) || n > mtu || !meshSmallUDP(b[:n:n]) {
			return nil, false
		}
		dst = append(dst, b[:n:n])
		b = b[n:]
	}
	if prev >= len(dst) {
		return nil, false
	}
	out := dst[:0]
	if prev > 0 {
		if w.accept(seq - 1) {
			out = dst[:prev]
			m.repairFirst.Add(1)
			m.smallRecovered.Add(uint64(prev))
		} else {
			m.repairDuplicates.Add(1)
		}
	}
	if w.accept(seq) {
		if seq <= w.checked {
			m.gapDelivered.Add(1)
		}
		out = append(out, dst[prev:]...)
	}
	return out, true
}
