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
	meshSmallBase   = 1080
	meshSmallMax    = 1120 // fits a 1200 byte QUIC packet, including its overhead
	meshSmallHeader = 10   // type, previous packet count, current sequence
)

// Keep room for QUIC framing and an ACK at the minimum path MTU.
// A wider batch is used only when both endpoints advertised support.
func (l *overlayLink) smallFrameLimit() int {
	if l.wideBatch {
		return meshSmallMax
	}
	return meshSmallBase
}
func meshSmallUDP(p []byte) bool {
	return len(p) >= 28 && len(p) <= repairLimit && p[0] == 0x45 && p[9] == 17 &&
		binary.BigEndian.Uint16(p[6:])&0x3fff == 0 && int(binary.BigEndian.Uint16(p[2:])) == len(p) &&
		binary.BigEndian.Uint16(p[20:]) != 53 && binary.BigEndian.Uint16(p[22:]) != 53
}

type meshSmallSender struct {
	last, saved                   time.Time
	observedLoss                  int64
	lostCount, atAck              uint64
	burst, priority, lastPriority bool
	lastProgress                  time.Time
	lastAck                       uint64
	streak                        int
	seq                           uint64
	previous                      [meshSmallMax]byte
	size, count                   int
	frame                         []byte
}

// Align busy links to a shared monotonic tick when that costs at most
// 2 ms of batching. Never extend the per-link latency budget.
var meshEpoch = time.Now()

func meshAlignedDelay(elapsed, budget time.Duration) time.Duration {
	tick := budget
	remaining := tick - elapsed%tick
	if remaining >= budget-2*time.Millisecond && remaining <= budget {
		return remaining
	}
	return budget
}

// A nearby first hop has more room for batching. Preserve the shorter
// window on slower paths, and do not charge a second full window at a relay.
func meshDenseDelay(rtt uint64, elapsed time.Duration) time.Duration {
	budget := 12 * time.Millisecond
	if rtt > 0 && rtt < 40000 {
		budget += min(4*time.Millisecond, time.Duration(40000-rtt)*time.Microsecond/4)
	}
	return meshAlignedDelay(elapsed, budget)
}

// On sustained transit, allow enough time to absorb the next local burst.
// Keep the shorter recovery deadline for unknown or long paths.
func meshDenseTransitDelay(rtt uint64) time.Duration {
	if rtt == 0 || rtt >= 80000 {
		return meshTransitDelay
	}
	return meshTransitDelay + min(4*time.Millisecond, time.Duration(80000-rtt)*time.Microsecond/8)
}

// No hold for sparse traffic. Bound the wait by the first packet, never
// reschedule it on arrival. Interrupt on ACKs, DNS, probes or large packets.
func (s *meshSmallSender) collect(ctx context.Context, l *overlayLink, dst []*overlayPacket, timer *time.Timer) int {
	q := l.queue
	now := time.Now()
	s.observe(now)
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
	// Only extend dense locally sourced bursts. Keep the original budget
	// for transit, loss recovery, light traffic and explicit low latency.
	if !dst[0].transit && s.count >= 2 && now.Sub(s.saved) < 8*time.Millisecond && (l.history == nil || !l.history.busy()) && now.UnixNano()-l.meshQUIC.lastLoss.Load() > int64(time.Second) {
		delay = meshDenseDelay(l.meshQUIC.rtt.Load(), now.Sub(meshEpoch))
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
	limit := l.smallFrameLimit()
	n, size := 0, 0
	for _, p := range packets {
		if !meshSmallUDP(p) || size+len(p) > limit-meshSmallHeader {
			break
		}
		n++
		size += len(p)
	}
	m := l.meshQUIC
	if cap(s.frame) < meshSmallMax {
		s.frame = make([]byte, meshSmallMax)
	}
	f := s.frame[:meshSmallHeader]
	s.seq++
	f[0], f[1] = meshSmallType, 0
	binary.BigEndian.PutUint64(f[2:], s.seq)
	// No extra wakeup or datagram for redundancy. Never displace new
	// payload, exceed the receive batch, or replay stale policy decisions.
	loss := m.lastLoss.Load()
	age := now.UnixNano() - loss
	copyPrevious := s.size > 0 && age >= 0 && age < int64(3*time.Second) && now.Sub(s.saved) < 30*time.Millisecond
	if copyPrevious && l.history != nil {
		copyPrevious = !l.history.busy() && s.protectLoss(m, now, loss, age)
	}
	if copyPrevious &&
		n+s.count <= reliableBatchPackets && size+s.size <= limit-len(f) && repairRoom(m) {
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
		s.frame = l.history.remember(s.seq, f, offset, now)
		l.history.retry(l, now)
		s.size = len(f) - offset
	} else {
		s.size = copy(s.previous[:], f[offset:])
	}
	s.count, s.saved, s.lastPriority = n, now, s.priority
	return n, nil
}

type meshSmallWindow struct {
	high, checked         uint64
	checks                [16]meshGapCheck
	final                 [8]meshGapCheck
	finalHead, finalCount int
	head, count           int
	seen                  [256]uint64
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

// A batch is consumed by one reader or writer. Keep the first four distinct
// node pairs so interleaved relay traffic does not evict a hot pair. Only
// positive node-to-node decisions may be remembered. Never cache clients,
// reverse-path exceptions or a decision across a table publication.
type meshHostBatch struct {
	routes    *meshRouteTable
	addresses *meshAddressTable
	entries   [4]meshHostEntry
	used      int
}

type meshHostEntry struct {
	pair    uint64
	next    *overlayLink // nil for delivery to the local node
	until   time.Time
	inbound *overlayLink
	relay   string
}

// Each cache belongs to exactly one authenticated session and direction.
// Refresh at batch boundaries. lookup also checks both snapshots on each
// hit because a route may change while we drain a batch.
func (b *meshHostBatch) refresh(s *Server) {
	var routes *meshRouteTable
	var addresses *meshAddressTable
	if s.mesh != nil {
		routes = s.mesh.routes.Load()
	}
	if a := s.cfg.Mesh.addresses; a != nil {
		addresses = a.table.Load()
	}
	if routes != b.routes || addresses != b.addresses {
		*b = meshHostBatch{routes: routes, addresses: addresses}
	}
}

func (b *meshHostBatch) lookup(s *Server, pair uint64) (*overlayLink, bool) {
	return b.lookupFrom(s, pair, nil, "")
}

func (b *meshHostBatch) lookupFrom(s *Server, pair uint64, incoming *overlayLink, relay string) (*overlayLink, bool) {
	for i := 0; i < b.used; i++ {
		e := &b.entries[i]
		if e.pair != pair {
			continue
		}
		if s.mesh != nil && b.routes != s.mesh.routes.Load() {
			break
		}
		if a := s.cfg.Mesh.addresses; a != nil && a.table.Load() != b.addresses {
			break
		}
		if e.next != nil && (e.next.ctx.Err() != nil || !e.until.IsZero() && !time.Now().Before(e.until)) {
			break
		}
		if e.inbound != nil && (incoming != e.inbound || relay != e.relay || !incoming.routing ||
			incoming.conn.Context().Err() != nil || !e.until.IsZero() && !time.Now().Before(e.until)) {
			break
		}
		return e.next, true
	}
	return nil, false
}

func (b *meshHostBatch) remember(pair uint64, next *overlayLink, until time.Time) {
	if b.used < len(b.entries) {
		b.entries[b.used] = meshHostEntry{pair: pair, next: next, until: until}
		b.used++
	}
}

// Only call on independently validated small UDP packets.
func meshHostPair(p []byte) uint64 { return binary.BigEndian.Uint64(p[12:20]) }

// One cache per TUN reader, never shared with ingress or writer decisions.
// A server's own VPN IP is reserved from the client pool. Only those exact
// host pairs bypass the client map. The writer still validates every batch.
func (b *meshHostBatch) tunHost(s *Server, p []byte) *overlayLink {
	if len(p) > s.cfg.MTU || !meshSmallUDP(p) {
		return nil
	}
	pair := meshHostPair(p)
	if link, hit := b.lookup(s, pair); hit {
		return link
	}
	b.refresh(s)
	if b.used == len(b.entries) {
		return nil
	}
	src, dst, valid := ipv4(p, s.cfg.MTU)
	if !valid || src != s.cfg.Mesh.local().IP {
		return nil
	}
	member, ok := s.cfg.Mesh.owner(dst)
	if !ok || member.IP != dst || member.ID == s.cfg.Mesh.ID {
		return nil
	}
	route, ok := s.mesh.route(member.ID)
	if !ok || !route.link.smallBatch {
		return nil
	}
	b.remember(pair, route.link, route.expires)
	return route.link
}

func (s *meshSmallSender) observe(now time.Time) {
	if now.Sub(s.last) > 25*time.Millisecond {
		s.streak = 0
	}
	s.last = now
	s.streak = min(3, s.streak+1)
}

// A single loss on a healthy link should not copy every batch for three
// seconds. Keep the full window for bursts, timeouts or stalled ACKs.
// Selective gap repair remains armed after redundant copies stop.
func (s *meshSmallSender) protectLoss(m *meshQUICMetrics, now time.Time, stamp, age int64) bool {
	acked := m.acked.Load()
	if acked != s.lastAck {
		s.lastAck, s.lastProgress = acked, now
	}
	if stamp != s.observedLoss {
		n := m.lost.Load()
		s.burst = n != s.lostCount+1 || s.observedLoss != 0 && stamp-s.observedLoss < int64(3*time.Second)
		s.observedLoss, s.lostCount, s.atAck = stamp, n, acked
	}
	if s.burst || s.priority || s.lastPriority || s.count < 3 || s.streak < 3 ||
		m.consecutivePTO.Load() != 0 || m.cwnd.Load() <= 4800 || acked-s.atAck < 12 || now.Sub(s.lastProgress) > 250*time.Millisecond {
		return true
	}
	rtt := m.rtt.Load()
	return rtt == 0 || age < int64(max(time.Second, time.Duration(min(rtt, 750000))*4*time.Microsecond))
}
