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
	requestedAt       time.Time // writer observation of explicit feedback for this sequence
	streamed          bool
	ingressGeneration uint64
	when              time.Time
	seq               uint64
	lastRetry         time.Time
	data              []byte
}

// A reader can report this many distinct holes before the writer runs.
// Keep queued feedback bounded to the same number of tracked ranges.
const meshGapSlots = 16

// Called only during negotiation, before publishing the link. Keep
// the original probe capacity in addition to a burst of gap requests.
func (l *overlayLink) enableMeshFeedback() {
	l.probes = make(chan []byte, cap(l.probes)+meshGapSlots)
	l.history = newMeshHistory(l.meshQUIC)
}

func newMeshHistory(m *meshQUICMetrics) *meshHistory {
	return &meshHistory{requests: make(chan meshGap, meshGapSlots), metrics: m}
}

type meshHistory struct {
	confirm bool // immutable, negotiated reliable feedback retries
	// The single receive producer remembers the last successful sends.
	// len(requests) identifies their still-queued suffix; the writer never
	// accesses this ring. Once dequeued, a second request is valid again.
	queued        [meshGapSlots]meshGap
	posted        uint64
	metrics       *meshQUICMetrics
	record        []byte // reused by the sole writer after synchronous Write returns
	witness       bool   // immutable after negotiation
	marked        uint64 // writer-owned, one marker per sequence
	lastHint      time.Time
	lastHintSeq   uint64
	shortNeed     uint64 // writer-only hint for the current unsent head
	streamACK     uint64
	streamAt      time.Time
	drainACK      uint64
	drainProgress time.Time
	reliable      controlChannel
	pair          [meshSmallMax]byte
	cache         [meshHistorySize]meshHistoryFrame
	requests      chan meshGap
	pending       meshGap
	blackoutRun   meshGap    // writer only, bounded by the original NACK
	deferredGap   meshGap    // first disjoint run, always before requests
	deferredTail  [3]meshGap // bounded lookahead when compacting a saturated queue
	rejected      uint64     // last sequence rejected locally, not a wire retry
	expires       time.Time
	last          time.Time
}

// The writer owns both buffers. After SendDatagram has consumed frame,
// rotate it into history and reuse the evicted slot for the next send.
// Strip any redundant prefix so retries carry only this sequence.
func (h *meshHistory) remember(seq uint64, frame []byte, offset int, now time.Time) []byte {
	// New work on this session ends quiet-path recovery.
	h.marked = 0
	slot := &h.cache[seq%meshHistorySize]
	slot.requestedAt = time.Time{}
	slot.streamed = false
	slot.ingressGeneration = 0
	slot.when, slot.seq, slot.lastRetry = now, seq, time.Time{}
	reuse := slot.data
	if offset > meshSmallHeader {
		frame[1] = 0
		frame = append(frame[:meshSmallHeader], frame[offset:]...)
	}
	slot.data = frame
	return reuse
}

// Record only the actual wire range, before compacting queued requests.
// The writer may be stalled on credit when routing changes. A loop's
// cached time can predate the request, so sample after dequeue.
func (h *meshHistory) noteRequest(g meshGap) {
	if !h.witness || g.first == 0 || g.last-g.first >= 64 {
		return
	}
	at := time.Now()
	for offset := uint64(0); offset <= g.last-g.first; offset++ {
		seq := g.first + offset
		f := &h.cache[seq%meshHistorySize]
		if f.seq == seq && f.requestedAt.IsZero() && f.lastRetry.IsZero() && !at.Before(f.when) {
			f.requestedAt = at
		}
	}
}

// Never enlarge a requested range or discard a partially covered one.
// Only positions in the 64-frame wire range can set bits in this mask.
func (h *meshHistory) covered(first, last uint64) bool {
	var mask uint64
	for n := min(uint64(len(h.requests)), h.posted, meshGapSlots); n > 0; n-- {
		prior := h.queued[(h.posted-n)%meshGapSlots]
		lo, hi := max(first, prior.first), min(last, prior.last)
		if lo <= hi {
			mask |= ((uint64(1) << (hi - lo + 1)) - 1) << (lo - first)
		}
	}
	return mask == (uint64(1)<<(last-first+1))-1
}

func (h *meshHistory) request(b []byte) {
	if len(b) != 17 {
		return
	}
	first, last := binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint64(b[9:])
	if first == 0 || last < first || last-first >= 64 || last == ^uint64(0) {
		return
	}
	if h.metrics != nil {
		h.metrics.gapReceived.Add(1)
		if h.covered(first, last) {
			h.metrics.gapMerged.Add(1)
			return
		}
	}
	select {
	case h.requests <- meshGap{first, last}:
		if h.metrics != nil {
			h.queued[h.posted%meshGapSlots] = meshGap{first, last}
			h.posted++
		}
	default:
		if h.metrics != nil {
			h.metrics.gapFull.Add(1)
		}
	}
}

// A full batch cannot be paired with its successor. On a quiet old
// path the normal two per turn may outlive the drain window. Spend
// extra credit only on a recently announced suffix with ACK progress.
// Reserve one round trip of the faster rate plus two turns of headroom.
// This does not grant permission to send or bypass the QUIC pacer.
func (h *meshHistory) drainCredit(m *meshQUICMetrics, now time.Time, batch int) bool {
	if h.marked < h.pending.last || h.marked-h.pending.first >= 128 || (batch > 2 && h.pending.last-h.pending.first < 7) || m.consecutivePTO.Load() != 0 {
		return false
	}
	tail := &h.cache[h.marked%meshHistorySize]
	if tail.seq != h.marked || now.Before(tail.when) || now.Sub(tail.when) >= meshDrainTTL {
		return false
	}
	rtt := max(m.rtt.Load(), m.latestRTT.Load())
	if rtt == 0 || rtt > 80000 {
		return false
	}
	lossACK := m.lossACKs.Load()
	ack := m.acked.Load()
	if ack <= lossACK || ack-lossACK < 3 {
		return false
	}
	if ack > h.drainACK {
		h.drainACK = ack
		h.drainProgress = now
	}
	if h.drainProgress.IsZero() || now.Sub(h.drainProgress) > time.Duration(rtt)*time.Microsecond {
		return false
	}
	cwnd, inflight := m.cwnd.Load(), m.inflight.Load()
	// Recheck each extra packet. A moderately loaded path may have
	// credit for three per turn but not four. Keep two turns in reserve
	// at the prospective rate, including the first two normal retries.
	return cwnd > inflight && cwnd-inflight >= uint64(batch)*1200*((rtt+4999)/5000+2)
}

// For short losses before retirement, only look ahead when a stream
// write can serve both records. A disjoint request retains its FIFO slot.
func (h *meshHistory) canPairShort(l *overlayLink, now time.Time) bool {
	m := l.meshQUIC
	return meshRecentBurst(m, now) && h.repairStreamReady(l)
}

// A contiguous request for three wide records can precede the second
// QUIC loss indication. Require independent evidence of recovery and
// enough credit for the whole write. No speculation beyond the NACK.
func (h *meshHistory) earlyTriple(l *overlayLink, now time.Time) bool {
	m := l.meshQUIC
	loss := m.lastLoss.Load()
	age := now.UnixNano() - loss
	if loss <= 0 || age < 0 || age >= int64(100*time.Millisecond) || !h.repairStreamReady(l) {
		return false
	}
	ack, prior := m.acked.Load(), m.lossACKs.Load()
	return ack > prior && ack-prior >= 8 && m.inflight.Load()+12000 < m.cwnd.Load()
}

func (h *meshHistory) repairStreamReady(l *overlayLink) bool {
	m := l.meshQUIC
	if !h.witness || h.reliable == nil || h.marked != 0 || len(l.queue) != 0 ||
		m.consecutivePTO.Load() != 0 {
		return false
	}
	ack, loss := m.acked.Load(), m.lossACKs.Load()
	return ack > loss && ack-loss >= 3 && m.inflight.Load()+4800 < m.cwnd.Load()
}

// Under credit pressure or during a burst, fold adjacent or overlapping NACKs
// into the current unsent range. Never widen across a hole, reinsert a
// retried prefix, renew a deadline or consume an unbounded input stream.
// Preserve the first non-mergeable request ahead of the channel.
func (h *meshHistory) foldBlocked(now time.Time) {
	n := len(h.requests)
	if h.metrics == nil || h.deferredTail[len(h.deferredTail)-1].first != 0 || h.pending.first == 0 || h.pending.first > h.pending.last ||
		n == 0 || h.expires.Sub(now) < 100*time.Millisecond {
		return
	}
	// Under pressure, compact up to three disjoint runs. Keep one slot
	// for the first non-mergeable item since channels have no peek.
	// Lookahead never advances the pending deadline or crosses a hole.
	compact := n >= meshGapSlots/2
	runs := [...]*meshGap{&h.pending, &h.deferredGap, &h.deferredTail[0], &h.deferredTail[1], &h.deferredTail[2]}
	i := 0
	for i+1 < len(runs) && runs[i+1].first != 0 {
		i++
	}
	if i > 0 && !compact {
		return
	}
	for ; n > 0; n-- {
		run := runs[i]
		g := <-h.requests
		h.noteRequest(g)
		if g.first < run.first || g.first > run.last+1 || g.last-run.first >= 64 {
			i++
			*runs[i] = g
			if !compact || i == len(runs)-1 {
				return
			}
			continue
		}
		run.last = max(run.last, g.last)
		h.metrics.gapMerged.Add(1)
	}
}
func (h *meshHistory) resumeDeferred(now time.Time) {
	if h.deferredGap.first != 0 && (h.pending.first == 0 || h.pending.first > h.pending.last) {
		h.pending, h.deferredGap = h.deferredGap, h.deferredTail[0]
		copy(h.deferredTail[:], h.deferredTail[1:])
		h.deferredTail[len(h.deferredTail)-1] = meshGap{}
		h.expires = now.Add(time.Second)
	}
}

// A queue held deliberately for aggregation isn't a writer backlog.
// During a confirmed burst use spare credit for one requested frame
// while the fresh batch is still collecting. The normal eligibility,
// pacing and source-session checks below apply on every attempt.
func (h *meshHistory) collectingRepair(l *overlayLink, now time.Time) bool {
	seq := h.pending.first
	m := l.meshQUIC
	if !h.witness || l.schedule == nil || seq == 0 || seq > h.pending.last ||
		m.consecutivePTO.Load() != 0 || !meshRecentBurst(m, now) || m.inflight.Load()+4800 >= m.cwnd.Load() {
		return false
	}
	f := &h.cache[seq%meshHistorySize]
	if f.seq != seq || !f.lastRetry.IsZero() || now.Before(f.when) || now.Sub(f.when) >= meshDrainTTL {
		return false
	}
	g := &l.schedule.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	mode := g.state.Load() & meshGateMask
	return (mode == meshGateLocal || mode == meshGateCapped || mode == meshGateTransit) && !g.immediate &&
		len(l.queue) < g.fullAt && g.due.Sub(now) > 3*time.Millisecond
}

// Under burst pressure a small requested frame can fit before a full
// MTU of credit returns. Keep a conservative allowance for QUIC framing,
// forbid pairing and recheck authorization on the normal writer path.
func (h *meshHistory) shortCredit(l *overlayLink, now time.Time) bool {
	m := l.meshQUIC
	seq := h.pending.first
	if !h.witness || h.reliable == nil || seq == 0 || seq > h.pending.last || len(l.queue) != 0 ||
		m.consecutivePTO.Load() != 0 || !(h.marked >= seq && h.marked-seq < 128 || meshRecentBurst(m, now)) {
		return false
	}
	slot := &h.cache[seq%meshHistorySize]
	if slot.seq != seq || !slot.lastRetry.IsZero() || now.Before(slot.when) || now.Sub(slot.when) >= meshDrainTTL ||
		len(slot.data) <= meshSmallHeader || len(slot.data) > 1024 {
		return false
	}
	cwnd, flight := m.cwnd.Load(), m.inflight.Load()
	need := uint64(len(slot.data)) + 128
	if cwnd > flight && cwnd-flight > need {
		return true
	}
	h.shortNeed = need
	return false
}

// A full-size frame at the head of a gap may never see a spare MTU
// while fresh DATAGRAMs consume every returning ACK. Once feedback has
// waited, submit one bounded write to QUIC's congestion-controlled repair stream.
// No alternate DATAGRAM on rejection. Normally admit one per measured
// RTT and require new ACK progress even on a retired link.
func (h *meshHistory) tryStreamHead(l *overlayLink, now time.Time) bool {
	seq := h.pending.first
	if !h.witness || h.reliable == nil || seq == 0 || seq > h.pending.last || len(l.queue) != 0 || h.expires.IsZero() {
		return false
	}
	m := l.meshQUIC
	ack := m.acked.Load()
	rtt := max(m.latestRTT.Load(), m.rtt.Load())
	if rtt == 0 || rtt > 350000 || m.cwnd.Load() < 2400 || m.consecutivePTO.Load() != 0 ||
		ack <= h.streamACK || ack-h.streamACK < 2 || ack <= m.lossACKs.Load() {
		return false
	}
	// With high RTT the first NACK can itself arrive after the
	// handover interval. Two pending sequences and two timed losses
	// corroborate pressure even after the short burst flag expires.
	last, prev := m.timeLossAt.Load(), m.priorTimeLossAt.Load()
	age := now.UnixNano() - last
	group := (seq < h.pending.last || len(h.requests) > 0 || h.deferredGap.first != 0) &&
		prev > 0 && last >= prev && last-prev <= int64(100*time.Millisecond) &&
		age >= 0 && age <= int64(500*time.Millisecond)
	// During a confirmed slow-path burst, allow a second repair turn
	// only after four new ACKs. The QUIC stream still shares congestion
	// control with fresh traffic. Never accelerate retired-link tails.
	interval := time.Duration(rtt) * time.Microsecond
	lossACK := m.lossACKs.Load()
	progress := ack > lossACK && ack-lossACK >= 4 && ack-h.streamACK >= 4
	if group && h.marked == 0 && rtt >= 100000 && progress {
		interval /= 2
	}
	if now.Sub(h.streamAt) < max(20*time.Millisecond, interval) {
		return false
	}
	if !group && h.expires.Sub(now) > 960*time.Millisecond {
		return false
	}
	f := &h.cache[seq%meshHistorySize]
	// A lost DATAGRAM retry still needs its final requested copy.
	// Keep the head until one complete feedback interval has passed.
	// Use the same ACK, RTT, loss and stream credit as a first copy.
	if !f.lastRetry.IsZero() && (f.streamed || now.Sub(f.lastRetry) < meshRetryDelay(l)) {
		return false
	}
	if f.seq != seq || now.Before(f.when) || (!group && now.Sub(f.when) >= meshDrainTTL) || now.Sub(f.when) >= time.Second ||
		len(f.data) <= meshSmallHeader || len(f.data) > meshSmallMax ||
		!(group || h.marked >= seq && h.marked-seq < 128 || meshRecentBurst(m, now)) {
		return false
	}
	if !f.eligible(l, seq, now) {
		h.pending.first++
		return true
	}
	// Two explicitly requested records may fit in less than one full
	// frame. Keep the single ACK/RTT admission, and check the second
	// source and route independently before sharing this write.
	var second []byte
	next := seq + 1
	// On a high-RTT active path one extra writer turn can outlive
	// the drain budget. Retain FIFO order and skip no unrequested data.
	if seq == h.pending.last && group && h.marked == 0 && f.lastRetry.IsZero() &&
		rtt >= 100000 && ack >= m.lossACKs.Load()+3 && len(f.data) < 1024 && now.Sub(f.when) < meshDrainTTL {
		if h.deferredGap.first == 0 {
			h.foldBlocked(now)
		}
		if seq == h.pending.last && h.deferredGap.first > next && h.deferredGap.first-seq <= 8 {
			next = h.deferredGap.first
		}
	}
	// On a slow active path the NACK and one credit wait can already
	// consume the normal pairing interval. Only share the existing 1024-byte
	// write for adjacent requests with fresh ACK progress. Never extend
	// route validity, retirement or the individual frame lifetime.
	pairWindow := meshDrainTTL
	if group && h.marked == 0 && seq < h.pending.last && f.lastRetry.IsZero() && rtt >= 160000 && ack >= m.lossACKs.Load()+3 {
		pairWindow = min(500*time.Millisecond, 2*time.Duration(rtt)*time.Microsecond)
	}
	if (seq < h.pending.last || next != seq+1) && len(f.data) < 1024 && now.Sub(f.when) < pairWindow {
		n := &h.cache[next%meshHistorySize]
		if n.seq == next && n.lastRetry.IsZero() && !now.Before(n.when) && now.Sub(n.when) < pairWindow &&
			len(n.data) > meshSmallHeader && len(f.data)+len(n.data)+4 <= 1024 && n.eligible(l, next, now) {
			second = n.data
		}
	}
	// On a slow path, finish a short three-record gap before the
	// next half-RTT wait can carry it past a route change. Stay inside
	// the pair's byte budget. Never bridge a hole or extend eligibility.
	var third []byte
	if second != nil && progress && group && rtt >= 160000 && h.marked == 0 &&
		next == seq+1 && h.pending.last == seq+2 && f.lastRetry.IsZero() &&
		now.Sub(f.when) < meshDrainTTL && len(l.queue) == 0 {
		t := &h.cache[(seq+2)%meshHistorySize]
		if t.seq == seq+2 && t.lastRetry.IsZero() && !now.Before(t.when) && now.Sub(t.when) < meshDrainTTL &&
			len(t.data) > meshSmallHeader && len(f.data)+len(second)+len(t.data)+6 <= 1024 &&
			t.eligible(l, seq+2, now) {
			third = t.data
		}
	}
	if !h.writeRecords(f.data, second, third) {
		return false
	}
	f.streamed = true
	f.retried(now)
	h.pending.first++
	count := uint64(1)
	if second != nil {
		if next != seq+1 {
			h.resumeDeferred(now)
		}
		n := &h.cache[next%meshHistorySize]
		n.streamed = true
		n.retried(now)
		h.pending.first++
		count++
	}
	if third != nil {
		t := &h.cache[(seq+2)%meshHistorySize]
		t.streamed = true
		t.retried(now)
		h.pending.first++
		count++
	}
	h.streamACK, h.streamAt, h.last = ack, now, now
	m.gapStreamHead.Add(1)
	m.gapReliable.Add(count)
	m.gapRetries.Add(count)
	return true
}

// Under credit pressure don't let a repeat NACK wait for an MTU just
// to discover the record is already protected or exhausted. Advance
// at most one wire range worth of records per writer turn, preserving
// deferred FIFO order. Reuse is a cache miss, never a successful
// repair. Require the replacement sequence in both metadata and payload.
func (h *meshHistory) advanceCovered(m *meshQUICMetrics, now time.Time) bool {
	var covered, missed, expired uint64
	for covered+missed+expired < 64 {
		seq := h.pending.first
		f := &h.cache[seq%meshHistorySize]
		if f.seq > seq && (f.seq-seq)%meshHistorySize == 0 && len(f.data) >= meshSmallHeader &&
			f.data[0] == meshSmallType && binary.BigEndian.Uint64(f.data[2:]) == f.seq {
			// The writer has already sent a newer generation in this
			// slot. Waiting for fresh QUIC credit cannot recover the old
			// frame. Do not consume the replacement's retry allowance.
			missed++
		} else if f.seq == seq && !f.streamed && !f.when.IsZero() && now.Sub(f.when) > time.Second &&
			(!f.lastRetry.IsZero() || now.Sub(f.when) > 2500*time.Millisecond) {
			// Even the longest blackout allowance in eligible cannot
			// rescue this request. Don't let it block a younger NACK.
			f.expire(m, seq)
			expired++
		} else if f.lastRetry.IsZero() {
			break
		} else if f.seq == seq && f.streamed {
			covered++
		} else if f.seq == 0 && len(f.data) >= meshSmallHeader && binary.BigEndian.Uint64(f.data[2:]) == seq {
			missed++
		} else {
			break
		}
		h.pending.first++
		if h.pending.first > h.pending.last {
			h.resumeDeferred(now)
			if h.pending.first > h.pending.last {
				select {
				case h.pending = <-h.requests:
					h.noteRequest(h.pending)
					h.expires = now.Add(time.Second)
				default:
				}
			}
			if h.pending.first > h.pending.last {
				break
			}
		}
	}
	if covered != 0 {
		m.streamCovered.Add(covered)
	}
	if missed != 0 {
		m.gapMiss.Add(missed)
	}
	return covered+missed+expired < 64 && h.pending.first <= h.pending.last
}

// Drain a long hole faster than it grows, without a separate timer.
// Reserve room for fresh traffic and never spend a second datagram on
// an isolated loss or while the writer has a backlog.
// Recheck access and routes at resend time. Entries allow one extra retry and
// expire even when the link is quiet or the congestion window is closed.
func (h *meshHistory) retry(l *overlayLink, now time.Time) {
	if h.pending.first != 0 && h.pending.first <= h.pending.last && !h.expires.IsZero() && !now.Before(h.expires) {
		// The wire parser caps each contiguous range at 64 records.
		for seq := h.pending.first; seq <= h.pending.last; seq++ {
			h.cache[seq%meshHistorySize].expire(l.meshQUIC, seq)
		}
		h.pending = meshGap{}
	}
	h.resumeDeferred(now)
	if !h.busy() {
		return
	}
	if l.ctx != nil && l.ctx.Err() != nil {
		h.pending = meshGap{}
		return
	}
	// Install the next FIFO head before testing credit. In particular,
	// a quiet retired writer must see its size after the preceding retry.
	h.shortNeed = 0
	if h.pending.first == 0 || h.pending.first > h.pending.last {
		select {
		case h.pending = <-h.requests:
			h.noteRequest(h.pending)
			h.expires = now.Add(time.Second)
		default:
			return
		}
	}
	if now.Sub(h.last) < 5*time.Millisecond || len(l.queue) > 2 && !h.collectingRepair(l, now) {
		return
	}
	short := !repairRoom(l.meshQUIC)
	if short && h.reliable != nil && h.witness && !h.advanceCovered(l.meshQUIC, now) {
		return
	}
	if short && !h.shortCredit(l, now) {
		if h.tryStreamHead(l, now) {
			h.shortNeed = 0
			return
		}
		if len(h.requests) >= 4 {
			h.foldBlocked(now)
		}
		l.meshQUIC.gapBlocked.Add(1)
		return
	}
	// A burst can arrive as individual NACKs from successive receiver
	// passes. Apply the same pacing as a contiguous wire request. Never
	// grant additional stream credit or change per-sequence checks.
	if h.witness && len(h.requests) > 0 && (len(h.requests) >= 4 || h.pending.first == h.pending.last && h.canPairShort(l, now)) &&
		len(l.queue) == 0 && l.meshQUIC.consecutivePTO.Load() == 0 &&
		(h.marked >= h.pending.last || meshRecentBurst(l.meshQUIC, now)) {
		f := &h.cache[h.pending.first%meshHistorySize]
		if f.seq == h.pending.first && !now.Before(f.when) && now.Sub(f.when) < meshDrainTTL {
			h.foldBlocked(now)
		}
	}
	budget := 1
	if len(l.queue) == 0 && l.meshQUIC.inflight.Load()+4800 < l.meshQUIC.cwnd.Load() &&
		(h.pending.last-h.pending.first >= 3 ||
			h.pending.first < h.pending.last && h.witness && h.drainCredit(l.meshQUIC, now, 2)) {
		// Finish a marked two-frame tail in this turn when the ACK
		// and congestion budgets allow. Each record still passes the
		// normal expiry, authorization and fresh-queue checks below.
		budget = 2
	}
	sentThisTurn := 0
	for h.pending.first <= h.pending.last {
		if sentThisTurn >= budget && (budget == 1 || sentThisTurn >= 4 || len(l.queue) > 0 || !h.drainCredit(l.meshQUIC, now, sentThisTurn+1)) {
			return
		}
		seq := h.pending.first
		h.pending.first++
		slot := &h.cache[seq%meshHistorySize]
		if !slot.eligible(l, seq, now) {
			if short {
				return
			}
			continue
		}
		frame := slot.data
		var paired *meshHistoryFrame
		// Reuse the negotiated previous/current layout. Both sequences must
		// be explicitly requested and still independently authorized.
		if !short && seq < h.pending.last {
			next := &h.cache[(seq+1)%meshHistorySize]
			if len(slot.data)+len(next.data)-meshSmallHeader <= l.smallFrameLimit() && next.eligible(l, seq+1, now) {
				if combined := h.combine(slot.data, next.data); combined != nil {
					frame, paired = combined, next
				}
			}
		}
		h.last = now
		// Independent stream records preserve the exact requested sequences.
		// During a burst, two nearby holes can share a write without copying
		// the intervening packets or spending another paced writer turn.
		nextSeq := seq + 1
		separate := seq == h.pending.last && h.deferredGap.first > nextSeq && h.deferredGap.first-seq <= 8
		if separate {
			nextSeq = h.deferredGap.first
		}
		if !short && paired == nil && (seq < h.pending.last || separate) && sentThisTurn == 0 && slot.lastRetry.IsZero() &&
			now.Sub(slot.when) < meshDrainTTL && (h.canPairShort(l, now) || h.pending.last-seq == 2 && h.earlyTriple(l, now)) {
			next := &h.cache[nextSeq%meshHistorySize]
			m := l.meshQUIC
			if (separate || len(slot.data)+len(next.data)-meshSmallHeader > l.smallFrameLimit()) &&
				next.lastRetry.IsZero() && now.Sub(next.when) < meshDrainTTL &&
				next.eligible(l, nextSeq, now) && len(l.queue) == 0 &&
				m.inflight.Load()+4800 < m.cwnd.Load() {
				// Finish a contiguous three-record tail in one write only with
				// fresh ACK progress and ample headroom for interactive data.
				var third []byte
				ack, loss := m.acked.Load(), m.lossACKs.Load()
				if !separate && h.pending.last-seq == 2 && ack > loss && ack-loss >= 8 && m.inflight.Load()+12000 < m.cwnd.Load() {
					f := &h.cache[(seq+2)%meshHistorySize]
					if f.lastRetry.IsZero() && !now.Before(f.when) && now.Sub(f.when) < meshDrainTTL && f.eligible(l, seq+2, now) {
						third = f.data
					}
				}
				if len(l.queue) == 0 && h.writeRecords(slot.data, next.data, third) {
					slot.streamed, next.streamed = true, true
					slot.retried(now)
					next.retried(now)
					if separate {
						h.resumeDeferred(now)
					}
					h.pending.first++
					count := uint64(2)
					if len(third) > 0 {
						f := &h.cache[(seq+2)%meshHistorySize]
						f.streamed = true
						f.retried(now)
						h.pending.first++
						count++
					}
					m.gapBurstStream.Add(count)
					m.gapReliable.Add(count)
					m.gapRetries.Add(count)
					return
				}
			}
		}
		second := !slot.lastRetry.IsZero() || paired != nil && !paired.lastRetry.IsZero()
		// On a collapsed window another lossy copy can exhaust the
		// retry budget before route convergence. Use the negotiated
		// repair stream for the first copy too, only under recent loss.
		// Still subject to repairRoom, per-frame expiry and fresh backlog.
		// When consecutive QUIC losses straddle a retirement, another
		// DATAGRAM on the same leg can consume the last drain interval.
		// Before the marker (or after fresh traffic clears it), two
		// adjacent, independently authorized requests that fit a single
		// frame also corroborate the loss. Keep an isolated first retry
		// on DATAGRAM until retirement. Never add a second send or timer.
		marked := h.marked >= seq && h.marked-seq < 128
		burst := !second && h.reliable != nil && (marked || paired != nil && h.witness) &&
			now.Sub(slot.when) < meshDrainTTL && meshRecentBurst(l.meshQUIC, now)
		if !burst && !second && paired == nil && sentThisTurn == 0 && seq == h.pending.last && !now.Before(slot.when) && now.Sub(slot.when) < meshDrainTTL {
			// A path-sized batch cannot be piggybacked on the next
			// normal-sized frame. With a NACK and a recent QUIC loss, avoid
			// gambling the first retry of the entire batch on another
			// DATAGRAM. Keep the normal credit, age and policy gates.
			burst = h.followsRepair(l, seq, now)
			if !burst && len(frame) > meshSmallWide && l.pathBatch && h.repairStreamReady(l) {
				last := l.meshQUIC.lastLoss.Load()
				age := now.UnixNano() - last
				burst = last > 0 && age >= 0 && age < int64(200*time.Millisecond)
			}
		}
		if !burst && !second && !short && paired == nil && seq > 1 && h.reliable != nil {
			burst = h.slowGapTail(l, slot, now)
		}
		reliable := (short || second || burst || h.reliable != nil && meshLossPressure(l.meshQUIC, now)) && h.sendReliable(frame)
		if burst && reliable {
			l.meshQUIC.gapBurstStream.Add(1)
		}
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
			if now.Sub(slot.when) > time.Second {
				l.meshQUIC.lateRepairs.Add(1)
			}
			slot.streamed = slot.streamed || reliable
			slot.retried(now)
			if paired != nil {
				if now.Sub(paired.when) > time.Second {
					l.meshQUIC.lateRepairs.Add(1)
				}
				paired.streamed = paired.streamed || reliable
				paired.retried(now)
				h.pending.first++
			}
			if sentThisTurn >= budget {
				l.meshQUIC.drainExtra.Add(1)
			}
			l.meshQUIC.gapRetries.Add(1)
			sentThisTurn++
			if !short && len(l.queue) == 0 && repairRoom(l.meshQUIC) {
				continue
			}
		}
		return
	}
}

// At high RTT the first NACK can arrive after the short burst window.
// A prior repair of the adjacent sequence corroborates the same outage.
// Change only the transport of an already admitted retry. Never extend
// a route grant, retry count, or the receiver's replay horizon.
func (h *meshHistory) slowGapTail(l *overlayLink, f *meshHistoryFrame, now time.Time) bool {
	age := now.Sub(f.when)
	if age < meshDrainTTL || age >= meshHandoverTTL || !h.witness || len(l.queue) != 0 {
		return false
	}
	prev := &h.cache[(f.seq-1)%meshHistorySize]
	if prev.seq != f.seq-1 || prev.lastRetry.IsZero() || now.Before(prev.lastRetry) ||
		now.Sub(prev.lastRetry) > 120*time.Millisecond || f.when.Before(prev.when) || f.when.Sub(prev.when) > 40*time.Millisecond {
		return false
	}
	m := l.meshQUIC
	rtt := max(m.rtt.Load(), m.latestRTT.Load())
	last, prior := m.timeLossAt.Load(), m.priorTimeLossAt.Load()
	since := now.UnixNano() - last
	return rtt >= 100000 && rtt <= 350000 && prior > 0 && last >= prior && last-prior <= int64(100*time.Millisecond) &&
		since >= 0 && since <= int64(500*time.Millisecond) && m.consecutivePTO.Load() == 0 && m.acked.Load() > m.lossACKs.Load()
}

// NACKs for one burst may arrive in different writer turns. Once a
// nearby earlier frame has actually been repaired, protect the remaining
// single record against another loss before a retirement marker arrives.
// Spend only the existing retry, never queue a duplicate or a timer.
func (h *meshHistory) followsRepair(l *overlayLink, seq uint64, now time.Time) bool {
	if !h.canPairShort(l, now) {
		return false
	}
	for d := uint64(1); d <= 4 && d < seq; d++ {
		f := &h.cache[(seq-d)%meshHistorySize]
		if f.seq == seq-d && !f.lastRetry.IsZero() && now.After(f.lastRetry) && now.Sub(f.lastRetry) <= 40*time.Millisecond && now.Sub(f.when) < meshDrainTTL {
			return true
		}
	}
	return false
}

func meshRecentBurst(m *meshQUICMetrics, now time.Time) bool {
	last, prev := m.lastLoss.Load(), m.previousLoss.Load()
	age := now.UnixNano() - last
	return prev > 0 && last >= prev && last-prev <= int64(40*time.Millisecond) && age >= 0 && age < int64(200*time.Millisecond)
}

func meshLossPressure(m *meshQUICMetrics, now time.Time) bool {
	if m.cwnd.Load() > 4800 {
		return false
	}
	last := m.lastLoss.Load()
	age := now.UnixNano() - last
	return age >= 0 && age < int64(250*time.Millisecond) && last != 0
}

// A repeat NACK can expire while QUIC is already retransmitting the
// record. Keep it in the total but do not call it an admission failure.
// A DATAGRAM retry or a recycled slot offers no such evidence.
func (f *meshHistoryFrame) expire(m *meshQUICMetrics, seq uint64) {
	if f.seq == seq && f.streamed {
		m.gapStreamExpired.Add(1)
	} else {
		m.gapUncovered.Add(1)
	}
	m.gapExpired.Add(1)
}

func (f *meshHistoryFrame) eligible(l *overlayLink, seq uint64, now time.Time) bool {
	if f.seq != seq {
		l.meshQUIC.gapMiss.Add(1)
		return false
	}
	if !f.lastRetry.IsZero() && now.Sub(f.lastRetry) < meshRetryDelay(l)/2 {
		l.meshQUIC.gapCooldown.Add(1)
		return false
	}
	// Only the first explicit request may use extra history. An ACK
	// after a blackout can already report normal RTT despite a long
	// contiguous hole. Corroborate the request with local QUIC losses
	// and the time span of the cached frames. Keep route expiry separate.
	if age := now.Sub(f.when); age > time.Second {
		rtt := time.Duration(min(l.meshQUIC.rtt.Load(), uint64(500000))) * time.Microsecond
		limit := min(2500*time.Millisecond, time.Second+4*max(0, rtt-100*time.Millisecond))
		if !f.lastRetry.IsZero() || age > limit && (age > 1800*time.Millisecond || !f.blackout(l, seq, now)) {
			f.expire(l.meshQUIC, seq)
			return false
		}
	}
	if !f.allowRequestedRepair(l, now, f.ingressGeneration, true) {
		if !f.relayFeedbackAllowed(l, now) {
			l.meshQUIC.deniedFeedback.Add(1)
			f.seq = 0
			return false
		}
		l.meshQUIC.relayAdmissions.Add(1)
	}
	return true
}

func (f *meshHistoryFrame) blackout(l *overlayLink, seq uint64, now time.Time) bool {
	h := l.history
	if h == nil || seq == 0 || h.pending.last < seq {
		return false
	}
	if seq >= h.blackoutRun.first && seq <= h.blackoutRun.last {
		return true
	}
	// A long outage may be split into a full 64-frame NACK and a
	// short suffix. Keep the original evidence only for an adjacent,
	// explicitly requested suffix immediately following a successful
	// retry. Do not bridge holes, grow past the receive split horizon
	// or reset the age, retry or route budgets.
	run := h.blackoutRun
	if run.first != 0 && run.last-run.first == 63 && seq == run.last+1 &&
		h.pending.last-run.first < 128 {
		prev := &h.cache[run.last%meshHistorySize]
		end := &h.cache[h.pending.last%meshHistorySize]
		if prev.seq == run.last && !prev.lastRetry.IsZero() && !now.Before(prev.lastRetry) &&
			now.Sub(prev.lastRetry) <= 80*time.Millisecond && !f.when.Before(prev.when) &&
			f.when.Sub(prev.when) <= 40*time.Millisecond && end.seq == h.pending.last && !end.when.After(now) {
			h.blackoutRun.last = h.pending.last
			return true
		}
	}
	if h.pending.last-seq < 15 {
		return false
	}
	end := &h.cache[h.pending.last%meshHistorySize]
	if end.seq != h.pending.last || end.when.After(now) || end.when.Sub(f.when) < 150*time.Millisecond {
		return false
	}
	// Remember the original range while pacing its suffix. A double
	// PTO during the retained interval also covers a silent path where
	// QUIC cannot declare a loss until feedback resumes.
	pto := l.meshQUIC.lastBlackoutPTO.Load()
	if !meshRecentBurst(l.meshQUIC, now) && (pto == 0 || pto < f.when.UnixNano() || pto > now.UnixNano()) {
		return false
	}
	h.blackoutRun = meshGap{seq, h.pending.last}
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
				w.queueGap(l, first, c.first-1, true)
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
				w.queueGap(l, first, c.first-1, true)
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
	// A delayed burst may straddle two request ranges. Only expand
	// the horizon for one continuous, witnessed hole. Keep the 64-frame
	// wire cap, and do not issue a second request for a large jump,
	// a sparse range, or a receiver without room to track both retries.
	// Up to two already delivered witnesses may still precede the gap.
	if end-start >= 63 && end-start <= 129 && w.count+2 <= len(w.checks) {
		first := start
		for first <= end && w.seen[first%256] == first {
			first++
		}
		last := end
		if last+1 < w.high && w.seen[(last+1)%256] != last+1 {
			last++
		}
		if first > 1 && first <= end && last-first >= 64 && last-first < 128 &&
			w.seen[(first-1)%256] == first-1 && w.seen[(last+1)%256] == last+1 &&
			w.allMissing(meshGap{first, first + 63}) && w.allMissing(meshGap{first + 64, last}) {
			w.checked = last
			w.trackSplitGap(l, now, first, last)
			return
		}
	}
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
	w.trackGap(l, now, start, last)
}

// Caller verifies a single contiguous 65..128 frame gap and two free checks.
func (w *meshSmallWindow) trackSplitGap(l *overlayLink, now time.Time, first, last uint64) {
	w.trackGap(l, now, first, first+63)
	w.trackGap(l, now, first+64, last)
	l.meshQUIC.splitGaps.Add(1)
}

func (w *meshSmallWindow) trackGap(l *overlayLink, now time.Time, start, last uint64) {
	w.requestGap(l, start, last)
	if w.count < len(w.checks) {
		firstCheck := now.Add(meshRetryDelay(l))
		check := meshGapCheck{meshGap: meshGap{start, last}, original: start,
			due: firstCheck.Add(time.Duration(min(last-start, 7)) * 6 * time.Millisecond)}
		// Recheck silent medium bursts before the old route retires too.
		// Any progress restores the full paced drain allowance.
		if last-start >= 3 {
			check.drainDue = check.due
			check.due = firstCheck.Add(6 * time.Millisecond)
		}
		insertMeshCheck(w.checks[:], w.head, w.count, check)
		w.count++
	}
}
func (w *meshSmallWindow) requestGap(l *overlayLink, start, last uint64) {
	w.queueGap(l, start, last, false)
}

// Local tag only. The writer restores meshGapType before either transport.
const (
	meshConfirmTag      byte = 0xfb
	meshFirstConfirmTag byte = 0xfa
)

func (w *meshSmallWindow) queueGap(l *overlayLink, start, last uint64, recheck bool) {
	b := make([]byte, 17)
	b[0] = meshGapType
	// On a high-RTT path after a sustained outage a first request
	// behind the DATAGRAM queue can outlive the retiring route.
	// Send one record through the existing negotiated repair stream.
	// sendConfirm restores the wire tag on fallback.
	if l.history != nil && l.history.confirm && (recheck ||
		last >= start && last-start >= 7 && l.meshQUIC.rtt.Load() >= 150000 &&
			!repairRoom(l.meshQUIC) && l.meshQUIC.cwnd.Load() != 0) {
		b[0] = meshConfirmTag
		if !recheck {
			b[0] = meshFirstConfirmTag
		}
	}
	binary.BigEndian.PutUint64(b[1:], start)
	binary.BigEndian.PutUint64(b[9:], last)
	select {
	case l.probes <- b:
		l.meshQUIC.gapRequests.Add(1)
		// A short run of interleaved loss can produce separate single
		// NACKs. Only count new, queued requests with a still missing
		// predecessor. Keep this out of the route selection deadline.
		if !recheck && start == last && start > w.singleSeq {
			now := time.Now()
			if prev := w.singleSeq; prev != 0 && start-prev <= 6 && now.Sub(w.singleAt) <= 100*time.Millisecond && w.seen[prev%256] != prev {
				l.meshQUIC.pairedGapAt.Store(int64(now.Sub(meshEpoch)))
			}
			w.singleSeq, w.singleAt = start, now
		}
		if last > start {
			// A retirement can withdraw this source at the next hop
			// before a multi-frame repair arrives. Only a queued NACK
			// earns time, never a rejected request or a single gap.
			m := l.meshQUIC
			rtt := time.Duration(min(m.rtt.Load(), uint64(80000))) * time.Microsecond
			pacing := time.Duration(min(last-start, uint64(15))) * 6 * time.Millisecond
			wait := min(140*time.Millisecond, 16*time.Millisecond+rtt+pacing)
			// A short suffix of a split request must not cut short
			// the prefix. Route selection still caps the entire switch
			// relative to the first detour observation.
			end := int64(time.Since(meshEpoch) + wait)
			for old := m.burstDeadline.Load(); end > old; old = m.burstDeadline.Load() {
				if m.burstDeadline.CompareAndSwap(old, end) {
					break
				}
			}
		}
	default:
		l.meshQUIC.gapLocalFull.Add(1)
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
	return !meshSmallUDP(p) || s.urgentSmall(p, now)
}

func (s *meshSmallSchedule) urgentSmall(p []byte, now time.Time) bool {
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
	return h.deferredGap.first != 0 || len(h.requests) != 0 || h.pending.first != 0 && h.pending.first <= h.pending.last
}

// The writer must continue servicing requests even after its producer has
// stopped (a route change or end of transfer). No new goroutine or periodic
// tick on a healthy or idle link. Only the writer reads pending and the cache.
// This hint is only armed for a blocked repair. The QUIC event loop
// never waits for the writer or invokes transport methods from a tracer.
func (m *meshQUICMetrics) creditReady() bool {
	need := m.creditBytes.Load()
	if need == 0 {
		return repairRoom(m)
	}
	cwnd, flight := m.cwnd.Load(), m.inflight.Load()
	return cwnd > flight && cwnd-flight > need
}

func (m *meshQUICMetrics) signalRepairCredit() {
	if ch := m.credit.Load(); ch != nil && m.creditReady() && m.credit.CompareAndSwap(ch, nil) {
		select {
		case *ch <- struct{}{}:
		default:
		}
	}
}

type meshIdleRepair struct {
	credit     chan struct{}
	waiting    *meshQUICMetrics
	tailCredit bool
	blockedACK uint64
	blocked    bool
	tailArmed  time.Time
	timer      *time.Timer
	tick       <-chan time.Time
	tail       time.Time
	fast       bool
}

func (r *meshIdleRepair) clearCredit() {
	if r.waiting != nil {
		r.tailCredit = false
		r.waiting.credit.CompareAndSwap(&r.credit, nil)
		r.waiting = nil
	}
}

func (r *meshIdleRepair) waitCredit(m *meshQUICMetrics) {
	r.waitBytes(m, 0)
}

// Publish only a byte threshold to the tracer. The writer still checks
// age, pacing, PTO, queue pressure and route authority on every wake.
func (r *meshIdleRepair) waitBytes(m *meshQUICMetrics, need uint64) {
	if r.credit == nil {
		r.credit = make(chan struct{}, 1)
	}
	r.waiting = m
	m.creditBytes.Store(need)
	m.credit.Store(&r.credit)
	// Cover the update that raced with registration.
	m.signalRepairCredit()
}

// The writer may observe an ACK after fresh traffic has already
// consumed the credit. Re-register immediately instead of sleeping until
// the fallback alarm. waitCredit covers the registration race.
func (r *meshIdleRepair) takeCredit() bool {
	if r.waiting == nil {
		return false
	}
	if !r.waiting.creditReady() {
		r.waitBytes(r.waiting, r.waiting.creditBytes.Load())
		return false
	}
	if r.waiting.creditBytes.Load() != 0 && !repairRoom(r.waiting) {
		r.waiting.gapPartialWake.Add(1)
	}
	return true
}

func (r *meshIdleRepair) creditSignal() <-chan struct{} {
	if r.waiting == nil {
		return nil
	}
	return r.credit
}

func (r *meshIdleRepair) stop() {
	r.clearCredit()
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

func (h *meshHistory) exhausted(seq uint64) bool {
	f := &h.cache[seq%meshHistorySize]
	return f.seq > seq || f.seq == 0 && !f.when.IsZero()
}

func (r *meshIdleRepair) next(h *meshHistory) <-chan meshGap {
	if h == nil {
		return nil
	}
	// A second NACK can already be queued when the last copy is sent.
	// Skip permanently exhausted or overwritten slots before arming a timer.
	// Keep any entry that can still become eligible with time.
	// Apply the same check to each already compacted range before
	// subscribing for ACKs. A deferred range may have been overwritten
	// while the preceding request waited for credit. Never read new
	// requests here. The fixed deferred array bounds this walk.
	for {
		for h.pending.first != 0 && h.pending.first <= h.pending.last && h.exhausted(h.pending.first) {
			h.pending.first++
		}
		if h.deferredGap.first == 0 || (h.pending.first != 0 && h.pending.first <= h.pending.last) {
			break
		}
		h.resumeDeferred(time.Now())
		h.shortNeed = 0
	}
	if h.pending.first != 0 && h.pending.first <= h.pending.last {
		if r.tailCredit {
			r.clearCredit()
		}
		if r.tick == nil || !r.fast {
			r.fast = true
			delay := 6 * time.Millisecond
			// Register before the first polling tick. A returning ACK can
			// now release the first retry immediately, even on a retired path.
			if m := h.metrics; m != nil && !repairRoom(m) {
				if left := time.Until(h.expires); left > delay {
					r.waitBytes(m, h.shortNeed)
					delay = min(left, 40*time.Millisecond)
				}
			}
			r.arm(delay)
		}
		return nil
	}
	// A tail waiting for an ACK must still accept gap requests.
	if r.tailCredit {
		return h.requests
	}
	r.clearCredit()
	r.blocked = false
	// A fresh batch can finish the gap before the fallback alarm.
	// Restore the silence deadline without an intermediate wake.
	if r.fast && len(h.requests) == 0 {
		r.fast = false
		if r.tail.IsZero() {
			r.stop()
			r.tick = nil
		} else {
			r.arm(max(0, time.Until(r.tail)))
			r.tailArmed = r.tail.Add(-40 * time.Millisecond)
		}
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
	if r.tailCredit {
		r.clearCredit()
		r.tailArmed = time.Time{}
	}
	previous := r.tail
	r.tail = s.saved.Add(40 * time.Millisecond)
	if !r.fast {
		// Leave at least 22ms until the next wake on slower paths.
		// At <=9ms between batches we can also reuse the next tick
		// through 24ms, leaving another full interval plus 7ms slack.
		// The logical tail and fast-repair deadline are unchanged.
		if !r.tailArmed.IsZero() && r.tick != nil {
			elapsed := s.saved.Sub(r.tailArmed)
			if elapsed >= 0 && (elapsed < 18*time.Millisecond ||
				elapsed <= 24*time.Millisecond && r.tail.Sub(previous) <= 9*time.Millisecond) {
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

// Only back off a repeated idle poll with a full window and no ACK
// progress. Fresh batches still retry immediately. Never delay the first
// check, tail notification, or a retry past its expiry.
func (r *meshIdleRepair) pendingDelay(m *meshQUICMetrics, expires, now time.Time) time.Duration {
	delay := meshRepairPoll(m)
	if delay <= 6*time.Millisecond {
		r.blocked = false
		return delay
	}
	ack := m.acked.Load()
	if r.blocked && r.blockedACK == ack && m.rtt.Load() >= 100000 && expires.After(now.Add(delay)) {
		delay = min(50*time.Millisecond, expires.Sub(now))
	}
	r.blocked, r.blockedACK = true, ack
	return delay
}

func (r *meshIdleRepair) wake(l *overlayLink, seq uint64, now time.Time) {
	r.clearCredit()
	r.tick = nil
	r.fast = false
	h := l.history
	h.retry(l, now)
	if h.busy() {
		r.fast = true
		delay := r.pendingDelay(l.meshQUIC, h.expires, now)
		if h.metrics != nil && !repairRoom(l.meshQUIC) && h.expires.After(now) {
			r.waitBytes(l.meshQUIC, h.shortNeed)
			// ACKs now re-arm even after a stale hint. During a repeated
			// no-progress interval avoid polling more often than once per
			// bounded RTT. The original expiry and fresh sends still preempt.
			fallback := 40 * time.Millisecond
			if r.blocked && delay >= 50*time.Millisecond {
				fallback = 80 * time.Millisecond
			}
			delay = min(h.expires.Sub(now), max(delay, fallback))
		}
		r.arm(delay)
		return
	}
	r.blocked = false
	if r.tail.IsZero() {
		return
	}
	if now.Before(r.tail) {
		r.arm(r.tail.Sub(now))
		r.tailArmed = r.tail.Add(-40 * time.Millisecond)
		return
	}
	// If the last send filled the congestion window, ACKs may free
	// room after this path has gone quiet. Reuse the existing writer timer
	// and bound the wait by the original history age. Never queue a copy
	// behind new traffic or revive a cancelled link.
	if m := l.meshQUIC; len(l.queue) == 0 && m.cwnd.Load() > 1200 && !repairRoom(m) && (l.ctx == nil || l.ctx.Err() == nil) {
		// A quiet or retired link may get no further writer turns. Subscribe
		// before sleeping so the first useful ACK can release the tail.
		// Keep a bounded fallback for connections without tracer updates.
		left := r.tail.Add(110 * time.Millisecond).Sub(now)
		if left > 15*time.Millisecond {
			// A feedback RTT can elapse while we wait for a full repair
			// frame. In a confirmed burst, use residual credit for the
			// sequence only. Keep the regular data and retirement gates.
			if h.witness && seq > h.lastHintSeq && m.consecutivePTO.Load() == 0 &&
				meshRecentBurst(m, now) && meshSwitchCredit(m) {
				h.hintTail(l, seq, now, true)
			}
			r.waitCredit(m)
			r.tailCredit = true
			r.arm(min(left, 40*time.Millisecond))
			return
		}
	}
	r.tail = time.Time{}
	if l.ctx != nil && l.ctx.Err() != nil {
		return
	}
	// A lost suffix may have no later data on this session. Report the
	// sequence only, so even retired relay data still needs explicit feedback.
	if h.witness && h.reliable != nil && len(l.queue) == 0 && seq != 0 {
		if loss := l.meshQUIC.lastLoss.Load(); loss != 0 && loss <= now.UnixNano() && now.UnixNano()-loss < int64(meshDrainTTL) {
			h.markTail(l, seq, now)
		}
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
					f.streamed, next.streamed = true, true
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
			f.streamed = reliable
			f.lastRetry = now
			l.meshQUIC.repairSent.Add(1)
		}
	}
}
