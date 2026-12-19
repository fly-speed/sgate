package vpn

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// On a sustained small-packet flow, let the first producer start the
// batching timer directly. The sole consumer stays parked until the
// deadline, priority traffic, or a full batch. No periodic idle tick.
// The mutex covers only the empty-queue handoff, never network I/O.
type meshBatchGate struct {
	ready            chan struct{}
	state            atomic.Int32
	due              time.Time
	transitLimit     time.Duration
	fullAt           int
	mu               sync.Mutex
	timer            *time.Timer
	last, first      time.Time
	dense, immediate bool
	spare            bool
	forwardReady     bool
	recentTransit    time.Time
	lastArrival      time.Time
	relayPeriod      time.Duration
	localDrain       time.Time
	lastDrainSample  time.Time
	localPeriod      time.Duration
	waitRelay        bool
	missedRelay      bool
	procs            int // match writer scheduling for the lifetime of this gate
}

const (
	meshGateIdle int32 = iota
	meshGateLocal
	meshGateCapped
	meshGateReady
	meshGateTransit
	meshGateBits = 3
	meshGateMask = (1 << meshGateBits) - 1
)

func relayRun(previous int, batch []*overlayPacket, eligible bool) int {
	if !eligible || len(batch) < 4 || !batch[0].transit || batch[0].queuedAt.IsZero() {
		return 0
	}
	for _, p := range batch[1:] {
		if !p.transit || p.queuedAt != batch[0].queuedAt {
			return 0
		}
	}
	return min(previous+1, 3)
}

// Publish mode and the actual packet budget together. Relay bursts can
// skip the gate mutex up to the real threshold, even after a partial carry.
func (g *meshBatchGate) publish(mode int32) {
	g.state.Store(int32(g.fullAt)<<meshGateBits | mode)
}

func (g *meshBatchGate) park(q chan *overlayPacket, timer *time.Timer, s *meshSmallSender, dense bool, limit int) <-chan time.Time {
	if s.streak < 3 || cap(timer.C) != 0 || len(q) != 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// Enqueue precedes notify. If notify already ran, the item is visible.
	if len(q) != 0 {
		return nil
	}
	if g.ready == nil {
		g.ready = make(chan struct{}, 1)
	}
	if g.procs == 0 {
		g.procs = runtime.GOMAXPROCS(0)
	}
	g.timer, g.last, g.dense = timer, s.last, dense
	// Estimate the next batch from the previous payload, excluding any
	// redundant copy. Mixed sizes still use the exact byte check in send.
	// Do not extend the timer or raise the threshold during loss recovery.
	g.fullAt = 11
	if dense && s.size > 0 && s.count >= 2 {
		g.fullAt = max(8, min(reliableBatchPackets, (limit-meshSmallHeader)*s.count/s.size))
	}
	g.spare = dense && s.count >= 3 && s.count+3 <= g.fullAt && !s.priority
	g.forwardReady = dense && s.relayRun >= 3
	g.first, g.due = time.Time{}, time.Time{}
	g.immediate = false
	g.waitRelay = false
	return timer.C
}

func (g *meshBatchGate) notify(l *overlayLink, urgent, transit bool) bool {
	// The writer clears the state before draining. Ordinary packets behind
	// an armed deadline need neither the gate mutex nor another wakeup.
	// Never skip the wake for a full frame or a priority packet.
	state := g.state.Load()
	mode := state & meshGateMask
	// An almost complete burst arriving just before expiry can share
	// the producer's scheduler turn. Check local arrivals only one packet short
	// of a full batch. Keep partial carries with tiny budgets parked.
	n := len(l.queue)
	limit := int(state >> meshGateBits)
	parked := mode != meshGateTransit && n < limit-1
	if transit {
		parked = (mode == meshGateCapped || mode == meshGateTransit) && n < limit-2
	}
	if mode == meshGateReady || (!urgent && parked) {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer == nil {
		return false
	}
	if g.immediate || len(l.queue) == 0 {
		return true
	}
	if transit {
		g.noteTransit(time.Now())
	}
	if g.first.IsZero() {
		if transit {
			g.first = g.recentTransit
		} else {
			g.first = time.Now()
		}
		if !urgent && len(l.queue) < g.fullAt && g.first.Sub(g.last) <= 25*time.Millisecond {
			rtt := l.meshQUIC.rtt.Load()
			delay := meshSmallDelay(rtt, transit)
			g.transitLimit = meshTransitDelay
			// A local TUN drain already spent a collection interval. During
			// recovery keep the short frame limit, but don't charge it a
			// second timer when the peer is making progress. This only
			// wakes the writer; the repair queue still has priority.
			if !g.dense && !transit && g.procs == 1 && len(l.queue) >= 5 &&
				l.meshServer != nil && meshReadBatched(l.meshServer.dev, g.first) &&
				l.meshQUIC.canReleaseDrain(g.first) {
				g.immediate = true
				g.ready <- struct{}{}
				g.publish(meshGateReady)
				return true
			}
			if g.dense && l.meshQUIC.denseReady(g.first) {
				// A relay notifies once after its whole burst. If three
				// preceding batches needed no local packets, release this
				// one in the producer turn instead of arming a short timer.
				// A local collection just completed. A substantial relay
				// burst cannot normally rendezvous with the next 12ms
				// drain within its shorter budget. Reuse this turn once.
				if transit && (g.procs == 1 && len(l.queue) >= 4 && g.missLocalDrain(l, rtt) ||
					g.forwardReady && len(l.queue) >= 4 ||
					g.procs == 1 && g.justDrained(l, len(l.queue))) &&
					l.meshQUIC.consecutivePTO.Load() == 0 {
					g.localDrain = time.Time{}
					g.immediate = true
					g.ready <- struct{}{}
					g.publish(meshGateReady)
					return true
				}
				g.transitLimit = meshRelayDeadline(g.first.Sub(meshEpoch), meshDenseTransitDelay(rtt))
				extra := g.spare && meshLongBatch(l.meshQUIC, rtt, g.first)
				if extra {
					g.transitLimit = max(g.transitLimit, 8*time.Millisecond)
				}
				if transit {
					delay = g.transitLimit
				} else {
					delay = meshDenseDelay(rtt, g.first.Sub(meshEpoch))
					// Spend at most one extra local collection interval
					// when a sustained flow leaves room for another burst.
					// A transit arrival still shortens this deadline.
					// The TUN already spent a collection interval. Do not
					// stack another spare window on top of that delay.
					if l.meshServer != nil && meshReadBatched(l.meshServer.dev, g.first) {
						// With one P the TUN reader normally drains the rest of
						// the batch before this ready writer starts running.
						if g.procs == 1 {
							g.noteLocalDrain(g.first)
							// A previously mixed link can reuse the next relay
							// notification. Never hold an urgent batch or wait
							// for a relay on a locally sourced path.
							if g.first.Sub(g.recentTransit) <= 24*time.Millisecond && l.meshQUIC.consecutivePTO.Load() == 0 && (g.spare || g.nearTransit(len(l.queue), rtt)) {
								delay = g.relayWait(l.meshQUIC)
								if delay == 0 {
									g.immediate = true
									g.ready <- struct{}{}
									g.publish(meshGateReady)
									return true
								}
								g.waitRelay = true
							} else {
								g.immediate = true
								g.ready <- struct{}{}
								g.publish(meshGateReady)
								return true
							}
						} else {
							delay = min(delay, 6*time.Millisecond)
							if g.spare && rtt > 0 && rtt <= 70000 && l.meshQUIC.consecutivePTO.Load() == 0 {
								delay += 2 * time.Millisecond
							}
						}
					} else if extra || g.spare && rtt > 0 && rtt <= 70000 && l.meshQUIC.consecutivePTO.Load() == 0 {
						delay = min(19*time.Millisecond, delay+4*time.Millisecond)
					}
				}
			}
			g.timer.Reset(delay)
			g.due = g.first.Add(delay)
			// Let a fresh TUN drain release a pending relay burst in the
			// same scheduler turn. Retain the original deadline if the
			// local flow stops or the device leaves batch mode.
			// A short relay burst can follow a full mixed batch. The
			// current queue, not the preceding size, determines whether
			// the next TUN drain has room to join the same writer turn.
			if transit && g.dense && l.meshServer != nil && g.procs == 1 && l.meshQUIC.consecutivePTO.Load() == 0 &&
				(g.spare || len(l.queue)+3 <= g.fullAt && meshReadBatched(l.meshServer.dev, g.first)) {
				g.publish(meshGateTransit)
			} else if transit {
				g.publish(meshGateCapped)
			} else {
				g.publish(meshGateLocal)
			}
			l.meshQUIC.batchStarts.Add(1)
			return true
		}
	} else if queued := len(l.queue); !urgent && !(transit && g.waitRelay) && queued < g.fullAt &&
		!(g.dense && (transit && queued >= g.fullAt-2 || !transit && g.fullAt >= 8 && queued == g.fullAt-1) && time.Until(g.due) <= time.Millisecond) {
		// A forwarded burst already waited on the previous hop. Only its
		// first packet may shorten a pending local timer, never extend it.
		if !transit && g.state.Load()&meshGateMask == meshGateTransit {
			if now := time.Now(); meshReadBatched(l.meshServer.dev, now) {
				g.noteLocalDrain(now)
				g.immediate = true
				g.ready <- struct{}{}
				g.publish(meshGateReady)
				return true
			}
			g.publish(meshGateCapped)
		}
		if transit && g.state.Load()&meshGateMask == meshGateLocal {
			// Compare against the arrival already sampled under the gate lock.
			// Charge processing time to the relay budget and wake directly
			// if the shorter deadline has already passed.
			if deadline := g.recentTransit.Add(g.transitLimit); deadline.Before(g.due) {
				left := time.Until(deadline)
				if left <= 0 {
					g.immediate = true
					g.ready <- struct{}{}
					g.publish(meshGateReady)
					return true
				}
				g.due = deadline
				g.timer.Reset(left)
			}
			g.publish(meshGateCapped)
		}
		return true
	}
	g.immediate = true
	// One token per park, even if the deadline races the producer.
	g.ready <- struct{}{}
	g.publish(meshGateReady)
	return true
}

// Keep the measured interval independent of the permission to wait.
// Missing a rendezvous invalidates recentTransit, but the next real
// arrival still has a predecessor. Avoid another blind timer on that pair.
func (g *meshBatchGate) noteTransit(now time.Time) {
	// Several QUIC packets from the same upstream collection can
	// arrive in separate reader turns. Keep the interval between
	// burst starts for prediction, but use the actual arrival for
	// transit deadlines. Never resurrect a missed rendezvous.
	delta := now.Sub(g.lastArrival)
	if delta >= 0 && delta <= 3*time.Millisecond && !g.missedRelay &&
		g.relayPeriod >= 9*time.Millisecond && g.relayPeriod <= 24*time.Millisecond {
		g.recentTransit = now
		return
	}
	g.relayPeriod = delta
	if g.missedRelay && (g.relayPeriod >= 100*time.Millisecond ||
		g.relayPeriod >= 9*time.Millisecond && g.relayPeriod <= 24*time.Millisecond) {
		g.missedRelay = false
	}
	g.lastArrival, g.recentTransit = now, now
}

// Estimate only from completed TUN collections. A long pause,
// partial read or early flush invalidates the estimate.
func (g *meshBatchGate) noteLocalDrain(now time.Time) {
	// Early forwarding consumes localDrain as a one-shot permission.
	// Keep the observation separate so the next completed TUN read can
	// still measure its interval without another blind timer. Neither
	// this timestamp nor an old period may authorize an early send.
	g.localPeriod = now.Sub(g.lastDrainSample)
	g.lastDrainSample, g.localDrain = now, now
}

// A mixed relay cannot extend its transit deadline. Skip the timer
// when even a drain arriving two milliseconds early would miss it.
func (g *meshBatchGate) missLocalDrain(l *overlayLink, rtt uint64) bool {
	// Linux timer slack can push an 18ms collection just past its
	// nominal interval. Only use that sample with fresh reader feedback
	// and spare credit. Never count the oversleep as future wait time.
	if g.localPeriod > 18*time.Millisecond && (l == nil || l.meshServer == nil ||
		g.localPeriod > 21*time.Millisecond || !meshReadBatched(l.meshServer.dev, g.first) ||
		!repairRoom(l.meshQUIC)) {
		return false
	}
	if g.localPeriod < 12*time.Millisecond || rtt == 0 {
		return false
	}
	age := g.first.Sub(g.localDrain)
	budget := meshDenseTransitDelay(rtt)
	if g.spare {
		budget = max(budget, 8*time.Millisecond)
	}
	return age >= 0 && min(g.localPeriod, 18*time.Millisecond)-age > budget+2*time.Millisecond
}

func (g *meshBatchGate) relayRemaining() time.Duration {
	start := g.recentTransit
	if !g.lastArrival.IsZero() && !start.IsZero() {
		start = g.lastArrival
	}
	return g.relayPeriod - g.first.Sub(start)
}

// After a full batch only try a new rendezvous for a small local
// drain with a measured transit arrival close enough to fit the
// initial wait. relayWait still vetoes recovery and exhausted credit.
func (g *meshBatchGate) nearTransit(n int, rtt uint64) bool {
	if n < 2 || n > 4 || n+6 > g.fullAt || rtt == 0 || g.relayPeriod < 9*time.Millisecond || g.relayPeriod > 24*time.Millisecond {
		return false
	}
	left := g.relayRemaining()
	return left >= 0 && left <= 3*time.Millisecond
}

// Spend the local wait only where the last complete relay interval
// predicts an arrival. A missed deadline clears recentTransit in release.
// Keep the first sample conservative and never add time during recovery.
func (g *meshBatchGate) relayWait(m *meshQUICMetrics) time.Duration {
	const initial = 4 * time.Millisecond
	if m.burstDeadline.Load() > int64(g.first.Sub(meshEpoch)) || m.cwnd.Load() != 0 && !repairRoom(m) {
		return 0
	}
	if g.relayPeriod < 9*time.Millisecond || g.relayPeriod > 24*time.Millisecond || m.rtt.Load() == 0 {
		// A failed rendezvous followed by an irregular interval gives
		// no useful prediction. Don't arm another blind timer until two
		// fresh arrivals establish a cadence or a new flow starts.
		if g.missedRelay && g.relayPeriod > 0 {
			return 0
		}
		return initial
	}
	if !repairRoom(m) {
		return 0
	}
	left := g.relayRemaining()
	if left < -2*time.Millisecond || left > 8*time.Millisecond {
		return 0
	}
	return min(8*time.Millisecond, max(initial, left+time.Millisecond))
}

func (g *meshBatchGate) release() time.Time {
	return g.releaseAfter(false)
}

// The sole writer knows whether it already consumed the early wakeup.
func (g *meshBatchGate) releaseAfter(consumed bool) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.state.Store(meshGateIdle)
		// A missed rendezvous is evidence against reusing the same
		// transit sample for another local batch. Re-arm on fresh transit.
		if g.waitRelay {
			g.missedRelay = !g.immediate
			if g.missedRelay {
				g.recentTransit = time.Time{}
			}
		}
		if g.immediate {
			// The deadline may have won the select. Never carry a token
			// into the next batch, or leave its predecessor's timer armed.
			if !g.due.IsZero() {
				g.timer.Stop()
			}
			if !consumed {
				select {
				case <-g.ready:
				default:
				}
			}
		}
		g.timer = nil
	}
	return g.first
}

// Align dense relay deadlines on a monotonic grid shared by active links.
// Sacrifice at most one millisecond of batching, never the recovery floor.
func meshRelayDeadline(elapsed, limit time.Duration) time.Duration {
	if limit <= meshTransitDelay || elapsed < 0 {
		return limit
	}
	return max(meshTransitDelay, meshAlignedDelay(elapsed, limit))
}

// The writer owns these packets until they are put back at the front of
// its next batch. They have not passed the outbound route check yet.
type meshCarry struct {
	packets [8]*overlayPacket
	n       int
}

func (c *meshCarry) discard() {
	for _, p := range c.packets[:c.n] {
		overlayPackets.Put(p)
	}
	clear(c.packets[:])
	c.n = 0
}

// A relay can deliver several packets at once, overshooting the producer
// threshold. Only defer a short suffix of a homogeneous burst, and only
// inside its original queue budget. Do not re-enqueue behind newer data.
func (c *meshCarry) hold(l *overlayLink, items []*overlayPacket, timer *time.Timer, now time.Time) <-chan time.Time {
	size := items[0].n
	if size <= 0 || cap(timer.C) != 0 || len(l.queue) > 0 {
		return nil
	}
	fit := (l.smallFrameLimit() - meshSmallHeader) / size
	extra := len(items) - fit
	if fit < 8 || extra <= 0 || extra > 4 {
		return nil
	}
	for _, p := range items {
		if p.urgent || p.redirects != 0 || p.n != size || !meshSmallUDP(p.data[:size]) {
			return nil
		}
	}
	m := l.meshQUIC
	m.spills.Add(1)
	if l.history.busy() || !m.denseReady(now) {
		return nil
	}
	first := items[fit].queuedAt
	if first.IsZero() {
		return nil
	}
	rtt := m.rtt.Load()
	transit := false
	for _, p := range items[fit:] {
		if p.queuedAt.IsZero() {
			return nil
		}
		if p.queuedAt.Before(first) {
			first = p.queuedAt
		}
		if p.transit {
			transit = true
		}
	}
	budget := meshDenseDelay(rtt, first.Sub(meshEpoch))
	if transit {
		budget = meshRelayDeadline(first.Sub(meshEpoch), meshDenseTransitDelay(rtt))
	}
	g := &l.schedule.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	remaining := time.Until(first.Add(budget))
	if g.timer != nil || len(l.queue) > 0 || remaining < time.Millisecond {
		return nil
	}
	c.n = copy(c.packets[:], items[fit:])
	if g.ready == nil {
		g.ready = make(chan struct{}, 1)
	}
	g.waitRelay = false
	g.first, g.timer, g.immediate, g.dense = first, timer, false, true
	g.fullAt = fit - extra
	// A transit arrival can shorten a local deadline.
	g.due, g.transitLimit = first.Add(budget), meshTransitDelay
	timer.Reset(remaining)
	if transit {
		g.publish(meshGateCapped)
	} else {
		g.publish(meshGateLocal)
	}
	m.carries.Add(1)
	return timer.C
}

func (c *meshCarry) take(dst []*overlayPacket) int {
	n := copy(dst, c.packets[:c.n])
	clear(c.packets[:])
	c.n = 0
	return n
}

// An isolated loss need not force short batches for a full second after
// ACKs resume. Require stronger evidence after a compact burst.
// Callers still test the repair backlog and urgent or redirected packets.
func (m *meshQUICMetrics) canReleaseDrain(now time.Time) bool {
	last := m.lastLoss.Load()
	age := now.UnixNano() - last
	rtt := m.rtt.Load()
	if last == 0 || rtt == 0 || rtt > 250000 || age < int64(rtt)*1000 || age > int64(time.Second) {
		return false
	}
	return m.consecutivePTO.Load() == 0 && m.acked.Load() > m.lossACKs.Load() &&
		m.cwnd.Load() > m.inflight.Load()+2400 && m.lastLoss.Load() == last
}

func (m *meshQUICMetrics) denseReady(now time.Time) bool {
	last := m.lastLoss.Load()
	age := now.UnixNano() - last
	if last == 0 || age > int64(time.Second) {
		return true
	}
	if age < int64(150*time.Millisecond) || m.consecutivePTO.Load() != 0 {
		return false
	}
	rtt := m.rtt.Load()
	if rtt == 0 || rtt > 250000 || age < int64(3*time.Duration(rtt)*time.Microsecond) {
		return false
	}
	if delta := last - m.previousLoss.Load(); delta < int64(time.Second) {
		// Distinguish one compact outage from repeated losses spread
		// over several RTTs. Require fresh progress and ample credit
		// before consolidating timers again. Never skip the repair queue.
		if delta < 0 || delta > int64(40*time.Millisecond) || age < int64(400*time.Millisecond) ||
			age < int64(6*time.Duration(rtt)*time.Microsecond) {
			return false
		}
		latest := m.latestRTT.Load()
		return latest > 0 && latest <= rtt+rtt/4 && m.acked.Load() >= m.lossACKs.Load()+16 &&
			m.cwnd.Load() > m.inflight.Load()+9600 && m.lastLoss.Load() == last
	}
	return m.acked.Load() >= m.lossACKs.Load()+3 && m.cwnd.Load() > m.inflight.Load()+4800
}

func meshReadBatched(dev Device, now time.Time) bool {
	d, ok := dev.(interface{ meshReadBatched(time.Time) bool })
	return ok && d.meshReadBatched(now)
}

// A long hop with spare batch capacity may absorb one more local burst.
// Never extend the hold during recovery or on an unmeasured link.
func meshLongBatch(m *meshQUICMetrics, rtt uint64, now time.Time) bool {
	if rtt <= 70000 || rtt > 120000 || m.consecutivePTO.Load() != 0 || m.acked.Load() == 0 {
		return false
	}
	loss := m.lastLoss.Load()
	return (loss == 0 || now.UnixNano()-loss > int64(time.Second)) && repairRoom(m)
}

// A full drain can span e.g. 14 + 2 QUIC records. With another batch
// already queued, keep the short suffix ahead of that batch instead of
// emitting an additional datagram. No timer or queue reinsertion. Leave
// mixed protocols, urgent traffic and short batches on the ordinary path.
func (c *meshCarry) pack(items []*overlayPacket, limit int) int {
	used, cut := meshSmallHeader, len(items)
	for i, p := range items {
		if p.urgent || p.redirects != 0 || !meshSmallUDP(p.data[:p.n]) {
			return len(items)
		}
		used += p.n
		if used > limit && cut == len(items) {
			cut = i
		}
	}
	if cut < 8 || cut == len(items) || used > 2*limit-meshSmallHeader {
		return len(items)
	}
	c.n = copy(c.packets[:], items[cut:])
	clear(items[cut:])
	return cut
}

// Flush the retiring path without waiting for more arrivals. A carried
// suffix has a deadline even when the ordinary queue is empty. The writer
// still revalidates the route and admission before sending.
func (g *meshBatchGate) flushRetired() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer == nil || g.immediate || g.due.IsZero() {
		return
	}
	g.immediate = true
	g.ready <- struct{}{}
	g.publish(meshGateReady)
}

// Only a confirmed, healthy local TUN cadence permits short relay groups
// to skip a timer. The local reader cannot drain again during this budget.
func (g *meshBatchGate) justDrained(l *overlayLink, n int) bool {
	age := g.first.Sub(g.localDrain)
	return n >= 3 && age >= 0 && age <= 3*time.Millisecond &&
		(n >= 6 || g.localPeriod >= 12*time.Millisecond && g.localPeriod <= 21*time.Millisecond &&
			l.meshServer != nil && meshReadBatched(l.meshServer.dev, g.first) && repairRoom(l.meshQUIC))
}
