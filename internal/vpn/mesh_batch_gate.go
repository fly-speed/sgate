package vpn

import (
	"sync"
	"sync/atomic"
	"time"
)

// On a sustained small-packet flow, let the first producer start the
// batching timer directly. The sole consumer stays parked until the
// deadline, priority traffic, or a full batch. No periodic idle tick.
// The mutex covers only the empty-queue handoff, never network I/O.
type meshBatchGate struct {
	state            atomic.Int32
	due              time.Time
	transitLimit     time.Duration
	fullAt           int
	mu               sync.Mutex
	timer            *time.Timer
	last, first      time.Time
	dense, immediate bool
}

const (
	meshGateIdle int32 = iota
	meshGateLocal
	meshGateCapped
)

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
	g.timer, g.last, g.dense = timer, s.last, dense
	// Estimate the next batch from the previous payload, excluding any
	// redundant copy. Mixed sizes still use the exact byte check in send.
	// Do not extend the timer or raise the threshold during loss recovery.
	g.fullAt = 11
	if dense && s.size > 0 && s.count >= 2 {
		g.fullAt = max(8, min(reliableBatchPackets, (limit-meshSmallHeader)*s.count/s.size))
	}
	g.first = time.Time{}
	g.immediate = false
	return timer.C
}

func (g *meshBatchGate) notify(l *overlayLink, urgent, transit bool) bool {
	// The writer clears the state before draining. Ordinary packets behind
	// an armed deadline need neither the gate mutex nor another wakeup.
	// Never skip the wake for a full frame or a priority packet.
	if !urgent && len(l.queue) < 8 {
		if state := g.state.Load(); state != meshGateIdle && (!transit || state == meshGateCapped) {
			return true
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer == nil {
		return false
	}
	if g.immediate || len(l.queue) == 0 {
		return true
	}
	if g.first.IsZero() {
		g.first = time.Now()
		if !urgent && len(l.queue) < g.fullAt && g.first.Sub(g.last) <= 25*time.Millisecond {
			rtt := l.meshQUIC.rtt.Load()
			delay := meshSmallDelay(rtt, transit)
			g.transitLimit = meshTransitDelay
			if g.dense && g.first.UnixNano()-l.meshQUIC.lastLoss.Load() > int64(time.Second) {
				g.transitLimit = meshRelayDeadline(g.first.Sub(meshEpoch), meshDenseTransitDelay(rtt))
				if transit {
					delay = g.transitLimit
				} else {
					delay = meshDenseDelay(rtt, g.first.Sub(meshEpoch))
				}
			}
			g.timer.Reset(delay)
			if transit {
				g.state.Store(meshGateCapped)
			} else {
				g.due = g.first.Add(delay)
				g.state.Store(meshGateLocal)
			}
			l.meshQUIC.batchStarts.Add(1)
			return true
		}
	} else if !urgent && len(l.queue) < g.fullAt {
		// A forwarded burst already waited on the previous hop. Only its
		// first packet may shorten a pending local timer, never extend it.
		if transit && g.state.Load() == meshGateLocal {
			if time.Until(g.due) > g.transitLimit {
				g.timer.Reset(g.transitLimit)
			}
			g.state.Store(meshGateCapped)
		}
		return true
	}
	g.immediate = true
	g.timer.Reset(0)
	g.state.Store(meshGateCapped)
	return true
}

func (g *meshBatchGate) release() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	// An urgent enqueue may have rearmed the timer just after it fired.
	if g.timer != nil {
		g.state.Store(meshGateIdle)
		// A normal deadline was already consumed. Only an immediate
		// reset can race with its delivery. The writer separately stops
		// the shared timer on shutdown.
		if g.immediate {
			g.timer.Stop()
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
	offset := (elapsed + limit) % (4 * time.Millisecond)
	if offset > time.Millisecond {
		return limit
	}
	return max(meshTransitDelay, limit-offset)
}

// The writer owns these packets until they are put back at the front of
// its next batch. They have not passed the outbound route check yet.
type meshCarry struct {
	packets [4]*overlayPacket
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
	if fit < 8 || extra <= 0 || extra > len(c.packets) {
		return nil
	}
	for _, p := range items {
		if p.urgent || p.redirects != 0 || p.n != size || !meshSmallUDP(p.data[:size]) {
			return nil
		}
	}
	m := l.meshQUIC
	m.spills.Add(1)
	if l.history.busy() || now.UnixNano()-m.lastLoss.Load() <= int64(time.Second) {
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
	g.first, g.timer, g.immediate = first, timer, false
	g.fullAt = max(8, fit-extra)
	// A transit arrival can shorten a local deadline.
	g.due, g.transitLimit = first.Add(budget), meshTransitDelay
	timer.Reset(remaining)
	if transit {
		g.state.Store(meshGateCapped)
	} else {
		g.state.Store(meshGateLocal)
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
