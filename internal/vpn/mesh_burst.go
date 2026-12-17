package vpn

import (
	"encoding/binary"
	"sync/atomic"
	"time"
)

// Same per-link writer for originals and retries. Only authenticated peers
// that negotiated this extension may ask for missing batch sequences.
const meshGapType = 5
const meshHistorySize = 256

type meshGap struct{ first, last uint64 }
type meshHistoryFrame struct {
	when      time.Time
	seq       uint64
	lastRetry time.Time
	data      []byte
}
type meshHistory struct {
	reliable controlChannel
	pair     [meshSmallMax]byte
	cache    [meshHistorySize]meshHistoryFrame
	requests chan meshGap
	pending  meshGap
	rejected uint64 // last sequence rejected locally, not a wire retry
	expires  time.Time
	last     time.Time
}

// The writer owns both buffers. After SendDatagram has consumed frame,
// rotate it into history and reuse the evicted slot for the next send.
// Strip any redundant prefix so retries carry only this sequence.
func (h *meshHistory) remember(seq uint64, frame []byte, offset int, now time.Time) []byte {
	slot := &h.cache[seq%meshHistorySize]
	slot.when, slot.seq, slot.lastRetry = now, seq, time.Time{}
	reuse := slot.data
	if offset > meshSmallHeader {
		frame[1] = 0
		frame = append(frame[:meshSmallHeader], frame[offset:]...)
	}
	slot.data = frame
	return reuse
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
// Recheck access and routes at resend time. Entries allow one extra retry and
// expire even when the link is quiet or the congestion window is closed.
func (h *meshHistory) retry(l *overlayLink, now time.Time) {
	if h.pending.first != 0 && h.pending.first <= h.pending.last && !h.expires.IsZero() && !now.Before(h.expires) {
		h.pending = meshGap{}
	}
	if !h.busy() {
		return
	}
	if l.ctx != nil && l.ctx.Err() != nil {
		h.pending = meshGap{}
		return
	}
	if len(l.queue) > 2 || now.Sub(h.last) < 5*time.Millisecond || !repairRoom(l.meshQUIC) {
		return
	}
	if h.pending.first == 0 || h.pending.first > h.pending.last {
		select {
		case h.pending = <-h.requests:
			h.expires = now.Add(time.Second)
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
		if !slot.eligible(l, seq, now) {
			continue
		}
		frame := slot.data
		var paired *meshHistoryFrame
		// Reuse the negotiated previous/current layout. Both sequences must
		// be explicitly requested and still independently authorized.
		if seq < h.pending.last {
			next := &h.cache[(seq+1)%meshHistorySize]
			if len(slot.data)+len(next.data)-meshSmallHeader <= l.smallFrameLimit() && next.eligible(l, seq+1, now) {
				if combined := h.combine(slot.data, next.data); combined != nil {
					frame, paired = combined, next
				}
			}
		}
		h.last = now
		second := !slot.lastRetry.IsZero() || paired != nil && !paired.lastRetry.IsZero()
		// On a collapsed window another lossy copy can exhaust the
		// retry budget before route convergence. Use the negotiated
		// repair stream for the first copy too, only under recent loss.
		// Still subject to repairRoom, per-frame expiry and fresh backlog.
		reliable := (second || h.reliable != nil && meshLossPressure(l.meshQUIC, now)) && h.sendReliable(frame)
		sent := reliable || l.conn.SendDatagram(frame) == nil
		// A locally rejected DATAGRAM never reached the wire. Keep the
		// same sequence and retry budget, using the negotiated repair
		// stream only while the link is still active.
		if !sent && h.reliable != nil && l.ctx != nil && l.ctx.Err() == nil {
			reliable = h.sendReliable(frame)
			sent = reliable
		}
		if reliable {
			l.meshQUIC.gapReliable.Add(1)
		}
		// Keep the first rejected sequence (including its paired successor)
		// for one more paced attempt. Reuse the existing expiry, policy
		// checks and idle timer. A permanent failure must not stall the gap.
		if !sent && l.ctx != nil && l.ctx.Err() == nil && h.rejected != seq {
			h.rejected = seq
			h.pending.first = seq
			return
		}
		if sent {
			slot.retried(now)
			if paired != nil {
				paired.retried(now)
				h.pending.first++
			}
			l.meshQUIC.gapRetries.Add(1)
			budget--
			if budget > 0 && len(l.queue) == 0 && repairRoom(l.meshQUIC) {
				continue
			}
		}
		return
	}
}

func meshLossPressure(m *meshQUICMetrics, now time.Time) bool {
	if m.cwnd.Load() > 4800 {
		return false
	}
	last := m.lastLoss.Load()
	age := now.UnixNano() - last
	return age >= 0 && age < int64(250*time.Millisecond) && last != 0
}

func (f *meshHistoryFrame) eligible(l *overlayLink, seq uint64, now time.Time) bool {
	if f.seq != seq || now.Sub(f.when) > time.Second || (!f.lastRetry.IsZero() && now.Sub(f.lastRetry) < meshRetryDelay(l)/2) {
		return false
	}
	if !f.repairAllowed(l, now) {
		if !f.relayFeedbackAllowed(l, now) {
			l.meshQUIC.deniedFeedback.Add(1)
			f.seq = 0
			return false
		}
		l.meshQUIC.relayAdmissions.Add(1)
	}
	return true
}

func (f *meshHistoryFrame) retried(now time.Time) {
	if f.lastRetry.IsZero() {
		f.lastRetry = now
	} else {
		f.seq = 0
	}
}

// Only original, locally framed payloads are retained in history.
func (h *meshHistory) combine(prev, cur []byte) []byte {
	if len(prev)+len(cur)-meshSmallHeader > meshSmallMax {
		return nil
	}
	count := 0
	for i, frame := range [2][]byte{prev, cur} {
		for body := frame[meshSmallHeader:]; len(body) > 0; {
			count++
			if count > reliableBatchPackets {
				return nil
			}
			body = body[int(binary.BigEndian.Uint16(body[2:])):]
		}
		if i == 0 {
			h.pair[1] = byte(count)
		}
	}
	out := h.pair[:meshSmallHeader]
	out[0] = meshSmallType
	copy(out[2:], cur[2:meshSmallHeader])
	out = append(out, prev[meshSmallHeader:]...)
	return append(out, cur[meshSmallHeader:]...)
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

// A later incoming batch normally drives a bounded recheck
// after a feedback round trip plus time to drain the original hole.
type meshGapCheck struct {
	meshGap
	original uint64
	missing  bool
	due      time.Time
	drainDue time.Time
}

// Insert into a bounded circular queue sorted by deadline. Changing
// the head deadline uses the same operation after removing the head.
// Equal deadlines stay FIFO. No scan is needed on ordinary arrivals.
func insertMeshCheck(q []meshGapCheck, head, count int, check meshGapCheck) {
	i := (head + count) % len(q)
	for count > 0 {
		prev := (i + len(q) - 1) % len(q)
		if !check.due.Before(q[prev].due) {
			break
		}
		q[i] = q[prev]
		i = prev
		count--
	}
	q[i] = check
}

func (w *meshSmallWindow) deferHead() {
	if w.count < 2 || !w.checks[(w.head+1)%len(w.checks)].due.Before(w.checks[w.head].due) {
		return
	}
	c := w.checks[w.head]
	w.head = (w.head + 1) % len(w.checks)
	insertMeshCheck(w.checks[:], w.head, w.count-1, c)
}

func meshRetryDelay(l *overlayLink) time.Duration {
	us := min(l.meshQUIC.rtt.Load(), uint64(200000))
	if us == 0 {
		us = 50000
	}
	return max(35*time.Millisecond, time.Duration(us)*time.Microsecond+20*time.Millisecond)
}

func (w *meshSmallWindow) allMissing(g meshGap) bool {
	if g.first == 0 || g.last-g.first >= 64 {
		return false
	}
	for n := g.first; ; n++ {
		if w.seen[n%256] == n {
			return false
		}
		if n == g.last {
			return true
		}
	}
}

// Wait for two newer frames for an isolated hole. For a burst, include
// the adjacent missing tail in the same request so the sender can pair
// repairs. A previous-batch copy has already been processed by decode.
func (w *meshSmallWindow) feedback(l *overlayLink) {
	w.feedbackAt(l, time.Now())
}
func (w *meshSmallWindow) feedbackAt(l *overlayLink, now time.Time) {
	if w.count > 0 {
		c := &w.checks[w.head]
		// A long burst needs extra drain time only once a repair has
		// arrived. Preserve that deadline on partial progress. Do not
		// let a lost request stall all frames behind the old route.
		for !c.drainDue.IsZero() && !now.Before(c.due) {
			if !w.allMissing(c.meshGap) {
				c.due = c.drainDue
			}
			c.drainDue = time.Time{}
			w.deferHead()
			c = &w.checks[w.head]
		}
		if !now.Before(c.due) {
			// A healed prefix is evidence that the sender has already drained
			// those frames. Keep one eight-frame grace interval for a tail
			// still in flight. A later witness lets us skip that interval too.
			if c.last-c.first >= 8 {
				first := c.first
				for first < c.last && w.seen[first%256] == first {
					first++
				}
				if first-c.first >= 8 {
					c.first = first - 8
					for witness := c.last; witness > first; witness-- {
						if w.seen[witness%256] == witness {
							c.first = first
							break
						}
					}
				}
			}
			end := c.first + min(c.last-c.first, 7)
			var drain time.Duration
			// If an entire long gap is still absent after the feedback RTT
			// and initial drain allowance, the first NACK may have been lost.
			// Repeat that same bounded range once. Partial progress keeps
			// the paced eight-frame checks and never requests healed frames.
			if c.first == c.original && end < c.last && w.allMissing(c.meshGap) {
				// Even with two pairs per 6 ms writer turn the sender
				// needs time to drain the extra frames before a final check.
				drain = time.Duration((c.last-end+3)/4) * 6 * time.Millisecond
				end = c.last
			}
			for c.first <= end && w.seen[c.first%256] == c.first {
				c.first++
			}
			if c.first <= end {
				first := c.first
				for c.first <= end && w.seen[c.first%256] != c.first {
					c.first++
				}
				c.missing = true
				w.requestGap(l, first, c.first-1)
			}
			if c.first > end {
				c.due = now.Add(48 * time.Millisecond)
			}
			if c.first > c.last {
				// Recheck only if a second request was actually needed. A
				// reverse-path loss or full sender queue can hide both requests.
				// The sender still permits at most two retransmissions.
				if c.original != 0 && c.missing && w.finalCount < len(w.final) {
					insertMeshCheck(w.final[:], w.finalHead, w.finalCount, meshGapCheck{meshGap: meshGap{c.original, c.last}, due: now.Add(2*meshRetryDelay(l) + drain)})
					w.finalCount++
				}
				w.head = (w.head + 1) % len(w.checks)
				w.count--
			} else {
				w.deferHead()
			}
		}
	}
	if w.finalCount > 0 {
		c := &w.final[w.finalHead]
		if !now.Before(c.due) {
			for c.first <= c.last && w.seen[c.first%256] == c.first {
				c.first++
			}
			first := c.first
			for c.first <= c.last && w.seen[c.first%256] != c.first {
				c.first++
			}
			if first < c.first {
				w.requestGap(l, first, c.first-1)
			}
			if c.first > c.last {
				w.finalHead = (w.finalHead + 1) % len(w.final)
				w.finalCount--
			}
		}
	}
	if w.high >= 3 {
		w.feedbackThrough(l, now, w.high-2)
	}
}

// A timer may also confirm a gap with a single later witness. Always
// stay below high and apply the same bounded feedback and retry rules.
func (w *meshSmallWindow) feedbackThrough(l *overlayLink, now time.Time, end uint64) {
	if end <= w.checked || end >= w.high {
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
	// Never move the 64-frame horizon forward just to include the tail.
	if end-start < 63 && w.seen[end%256] != end && w.seen[(end+1)%256] != end+1 {
		end++
	}
	last := start
	for last < end && w.seen[(last+1)%256] != last+1 {
		last++
	}
	w.checked = last
	w.requestGap(l, start, last)
	if w.count < len(w.checks) {
		firstCheck := now.Add(meshRetryDelay(l))
		check := meshGapCheck{meshGap: meshGap{start, last}, original: start,
			due: firstCheck.Add(time.Duration(min(last-start, 7)) * 6 * time.Millisecond)}
		if last-start >= 8 {
			check.drainDue = check.due
			check.due = firstCheck.Add(6 * time.Millisecond)
		}
		insertMeshCheck(w.checks[:], w.head, w.count, check)
		w.count++
	}
}
func (w *meshSmallWindow) requestGap(l *overlayLink, start, last uint64) {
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
	gate      meshBatchGate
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
	// Explicit priority always wins. While the reply budget is spent,
	// avoid hashing every packet and touching both shared flow tables.
	last := s.lastFlush.Load()
	stamp := now.UnixNano()
	if stamp-last < 80e6 {
		return false
	}
	k := meshSmallKey(p, false)
	v := s.recent[k%256].Load()
	if v == 0 || uint32(v>>32) != k || uint32(now.UnixMicro())-uint32(v) > 3000 {
		return false
	}
	// A bidirectional bulk flow often looks like a fast reply.
	if b := s.bulk[k%256].Load(); b != 0 && uint32(b>>32) == k && uint32(now.UnixMicro())-uint32(b) < 100000 {
		return false
	}
	return s.lastFlush.CompareAndSwap(last, stamp)
}

const meshTransitDelay = 5 * time.Millisecond

func meshSmallDelay(rtt uint64, transit bool) time.Duration {
	if rtt == 0 {
		rtt = 50000
	}
	delay := 9*time.Millisecond + time.Duration(min(rtt, 50000))*time.Microsecond/25
	if transit {
		delay = min(delay, meshTransitDelay)
	}
	return delay
}

func (h *meshHistory) busy() bool {
	return len(h.requests) != 0 || h.pending.first != 0 && h.pending.first <= h.pending.last
}

// The writer must continue servicing requests even after its producer has
// stopped (a route change or end of transfer). No new goroutine or periodic
// tick on a healthy or idle link. Only the writer reads pending and the cache.
type meshIdleRepair struct {
	tailArmed time.Time
	timer     *time.Timer
	tick      <-chan time.Time
	tail      time.Time
	fast      bool
}

func (r *meshIdleRepair) stop() {
	if r.timer != nil {
		r.timer.Stop()
	}
}

func (r *meshIdleRepair) arm(d time.Duration) {
	r.tailArmed = time.Time{}
	if r.timer == nil {
		r.timer = time.NewTimer(d)
	} else {
		r.timer.Reset(d)
	}
	r.tick = r.timer.C
}

func (r *meshIdleRepair) next(h *meshHistory) <-chan meshGap {
	if h == nil {
		return nil
	}
	if h.pending.first != 0 && h.pending.first <= h.pending.last {
		if r.tick == nil || !r.fast {
			r.fast = true
			r.arm(6 * time.Millisecond)
		}
		return nil
	}
	return h.requests
}

// Missing final sequences have no successors to trigger gap detection.
// After a sustained stream falls silent, repeat its last two frames at most
// once, using the original sequence numbers for receiver deduplication.
func (r *meshIdleRepair) sent(s *meshSmallSender) {
	if s.streak < 3 && r.tail.IsZero() {
		return
	}
	r.tail = s.saved.Add(40 * time.Millisecond)
	if !r.fast {
		// Keep the logical silence deadline exact. During a dense burst,
		// reuse the pending wake while it has at least 22ms left. wake
		// checks tail again before sending and fast repairs always preempt.
		if !r.tailArmed.IsZero() && r.tick != nil {
			if elapsed := s.saved.Sub(r.tailArmed); elapsed >= 0 && elapsed < 18*time.Millisecond {
				return
			}
		}
		r.arm(40 * time.Millisecond)
		r.tailArmed = s.saved
	}
}

// A full congestion window won't release space until ACKs arrive.
// Back off only the fallback timer. A new batch still calls retry directly.
func meshRepairPoll(m *meshQUICMetrics) time.Duration {
	const quick = 6 * time.Millisecond
	if repairRoom(m) {
		return quick
	}
	return max(quick, time.Duration(min(m.rtt.Load(), 80000))*time.Microsecond/4)
}

func (r *meshIdleRepair) wake(l *overlayLink, seq uint64, now time.Time) {
	r.tick = nil
	r.fast = false
	h := l.history
	h.retry(l, now)
	if h.busy() {
		r.fast = true
		r.arm(meshRepairPoll(l.meshQUIC))
		return
	}
	if r.tail.IsZero() {
		return
	}
	if now.Before(r.tail) {
		r.arm(r.tail.Sub(now))
		return
	}
	// If the last send filled the congestion window, ACKs may free
	// room after this path has gone quiet. Reuse the existing writer timer
	// and bound the wait by the original history age. Never queue a copy
	// behind new traffic or revive a cancelled link.
	if m := l.meshQUIC; len(l.queue) == 0 && m.cwnd.Load() > 1200 && !repairRoom(m) && (l.ctx == nil || l.ctx.Err() == nil) {
		wait := max(15*time.Millisecond, meshRepairPoll(m))
		if now.Add(wait).Before(r.tail.Add(110 * time.Millisecond)) {
			r.arm(wait)
			return
		}
	}
	r.tail = time.Time{}
	if l.ctx != nil && l.ctx.Err() != nil {
		return
	}
	for _, n := range [...]uint64{seq - 1, seq} {
		if len(l.queue) > 0 || !repairRoom(l.meshQUIC) {
			return
		}
		f := &h.cache[n%meshHistorySize]
		if n == 0 || f.seq != n || !f.lastRetry.IsZero() || now.Sub(f.when) > 150*time.Millisecond || !f.repairAllowed(l, now) {
			continue
		}
		// If the last data and its copies cross the same loss burst,
		// there may be no later sequence to elicit a NACK. Protect the
		// tail on the dedicated stream when the path is under pressure.
		pressure := h.reliable != nil && meshLossPressure(l.meshQUIC, now)
		// Carry both tail sequences in a single negotiated repair record.
		// On write failure retain independent DATAGRAMs and sequence IDs.
		if pressure && n < seq {
			next := &h.cache[seq%meshHistorySize]
			if next.seq == seq && next.lastRetry.IsZero() && now.Sub(next.when) <= 150*time.Millisecond && len(f.data)+len(next.data)-meshSmallHeader <= l.smallFrameLimit() && next.repairAllowed(l, now) {
				if pair := h.combine(f.data, next.data); pair != nil && len(l.queue) == 0 && repairRoom(l.meshQUIC) && h.sendReliable(pair) {
					f.lastRetry, next.lastRetry = now, now
					l.meshQUIC.gapReliable.Add(1)
					l.meshQUIC.repairSent.Add(2)
					return
				}
			}
		}
		reliable := pressure && h.sendReliable(f.data)
		if reliable {
			l.meshQUIC.gapReliable.Add(1)
		}
		if reliable || l.conn.SendDatagram(f.data) == nil {
			f.lastRetry = now
			l.meshQUIC.repairSent.Add(1)
		}
	}
}
