package vpn

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"time"
)

// Only TCP may use the independently replaceable lane. ACKs, short
// requests and mixed batches keep their original delivery paths.
func meshBulkBatch(ps [][]byte) bool {
	large := false
	for _, p := range ps {
		if len(p) < 20 || p[0]>>4 != 4 || p[9] != 6 {
			return false
		}
		large = large || len(p) > 768
	}
	return large
}

// The caller has authenticated the same initiator, checked the active
// grant and matched the parent selection ID. Never publish a route here.
func (m *meshNetwork) bindBulk(l *overlayLink, c *meshConnection, st controlChannel, n MeshMember, parent string, dial, secondary bool) bool {
	r, ok := c.connection.(*recordConnection)
	if !ok || r.packetHandler == nil {
		return false
	}
	if dial {
		var ack string
		if readJSON(st, &ack) != nil || ack != parent {
			return false
		}
	}
	slot, bound := &l.bulk, &l.bulkBound
	if secondary {
		slot, bound = &l.spare, &l.spareBound
	}
	if !bound.CompareAndSwap(false, true) {
		return false
	}

	stop := context.AfterFunc(l.ctx, func() { r.finish(context.Canceled) })
	defer stop()
	if !dial && writeJSON(st, parent) != nil {
		bound.Store(false)
		return false
	}
	st.SetDeadline(time.Time{})
	// This socket carries neither heartbeats nor short requests. Allow
	// one local WAN queue worth of segments to cross short ACK gaps
	// without spilling a GSO burst back into the inner TCP sender.
	_ = setTCPNotSentLowat(r.raw, meshBulkLow)
	meshBulkTimeout(r.raw, false, l.preferDirect)
	// A one-way outage can also swallow FIN/RST. Do not hold the
	// binding lock for the lifetime of the old socket. Only the current
	// authenticated initiator can replace its own lane.
	old := slot.Swap(r)
	bound.Store(false)
	if old != nil {
		old.finish(context.Canceled)
	}
	defer slot.CompareAndSwap(r, nil)
	var host [reliableBatchPackets][]byte
	var batch meshHostBatch
	if r.setPacketHandler(l.ctx, func(ps [][]byte) error {
		m.mu.Lock()
		current := m.links[n.ID] == l
		m.mu.Unlock()
		if !current || l.ctx.Err() != nil || slot.Load() != r {
			return context.Canceled
		}
		var size uint64
		for i, b := range ps {
			if len(b) < 22 || b[0] != 2 || b[1] != 0 || b[2]>>4 != 4 || b[11] != 6 {
				return errors.New("unexpected mesh bulk record")
			}
			ps[i] = b[2:]
			size += uint64(len(ps[i]))
		}
		r.bulkReceived.Store(true)
		l.sideProgress.Add(1)
		l.bulkRecent.Store(time.Now().UnixNano())
		l.stats.overlayRX.Add(size)
		l.trafficRX.Add(size)
		m.s.receiveMeshBatch(n, ps, l, host[:0], &batch)
		clear(host[:len(ps)])
		return nil
	}) != nil {
		return false
	}
	kind := "bulk"
	if secondary {
		kind = "bulk_spare"
	}
	if l.multiHop && time.Since(l.started) < 15*time.Second {
		sample := meshTCPSample(r, time.Now())
		m.mu.Lock()
		if m.links[n.ID] == l {
			m.seedHostLocked(l, sample)
		}
		m.mu.Unlock()
	}
	m.logLifecycle(kind+"_connected", n.ID, "", "tcp", l, "authenticated", 0)
	if l.bulkStandby {
		m.watchBulkProgress(l, r, n.ID, secondary)
	} else {
		<-r.Context().Done()
	}
	m.logLifecycle(kind+"_disconnected", n.ID, "", "tcp", l, meshErrorClass(r.failure()), 0)
	return true
}

// Extend only a timed out pipe read when an independently authenticated
// socket made progress during this frame. Retry the same read, never restart
// JSON decoding after a partial length prefix or body.
type meshControlGrace struct {
	controlChannel
	link     *overlayLink
	progress uint64
	until    time.Time
}

func (g *meshControlGrace) begin(deadline time.Time) {
	g.progress = g.link.sideProgress.Load()
	g.until = deadline.Add(4 * time.Second)
	if g.link.preferDirect {
		g.until = deadline.Add(8 * time.Second)
	}
}
func (g *meshControlGrace) Read(b []byte) (int, error) {
	n, err := g.controlChannel.Read(b)
	if !errors.Is(err, os.ErrDeadlineExceeded) || g.link.sideProgress.Load() == g.progress || !time.Now().Before(g.until) {
		return n, err
	}
	until := g.until
	g.until = time.Time{}
	if g.SetReadDeadline(until) != nil {
		return n, err
	}
	if n > 0 {
		return n, nil
	}
	return g.controlChannel.Read(b)
}

const meshBulkLow = 512 << 10

// After repeated loss, allow up to two more local bursts to keep the
// outer sender supplied while inner ACKs are delayed. Use hysteresis.
func meshBulkHeadroom(deep bool, lossBP int, rtt time.Duration, txKiB int) bool {
	if rtt < 100*time.Millisecond || rtt > 450*time.Millisecond || txKiB < 128 || lossBP < 200 {
		return false
	}
	return deep || lossBP >= 500 && txKiB >= 256
}

func (r *recordConnection) bulkWriteTimeout() time.Duration {
	if r.bulkLossy.Load() {
		return 5 * time.Second
	}
	return 2 * time.Second
}

func (l *overlayLink) activeBulk() *recordConnection {
	if l.bulkUsingSpare.Load() {
		return l.spare.Load()
	}
	return l.bulk.Load()
}

// Compare authenticated lanes only between bursts, with no outstanding
// data. WAN flows to the same host can take different public paths.
// Small RTT differences or an impaired standby do not justify a move.
func preferIdleBulk(a, b meshSample, lossy bool) bool {
	if a.rtt < 100*time.Millisecond || b.rtt <= 0 || b.sent == 0 || b.lost*100 >= b.sent*2 {
		return false
	}
	if a.bytes >= 1<<20 && !lossy {
		return false
	}
	return a.rtt-b.rtt >= max(20*time.Millisecond, a.rtt/8) ||
		lossy && a.sent >= 256 && a.lost*20 >= a.sent && b.rtt <= a.rtt
}

// Keep one writer per direction. Rebinding alone never switches a flow.
func (l *overlayLink) bulkWriter(batch [][]byte) *recordConnection {
	if !l.bulkCapable {
		return nil
	}
	if !meshBulkBatch(batch) {
		return nil
	}
	spare := l.bulkUsingSpare.Load()
	current, other := &l.bulk, &l.spare
	if spare {
		current, other = other, current
	}
	if r := current.Load(); r != nil && r.ctx.Err() == nil {
		if move := l.bulkMove.Swap(nil); move != nil && move.from == r && move.to == other.Load() && time.Since(move.at) < 2*time.Second {
			if l.drainBulk(move, spare) {
				return move.to
			}
			if r.ctx.Err() != nil {
				return l.bulkWriter(batch)
			}
		}
		if l.bulkStandby && l.bulkExtra > 0 {
			now := time.Now()
			if now.UnixNano()-l.bulkRecent.Load() >= int64(2*time.Second) && now.UnixNano()-l.bulkSwitched.Load() >= int64(45*time.Second) {
				if alt := other.Load(); alt != nil && alt.ctx.Err() == nil && alt.bulkRetired.Load() == 0 {
					a, ap := meshTCPProgress(r, now)
					b, bp := meshTCPProgress(alt, now)
					if !ap && !bp && !r.bulkProven.Load() && preferIdleBulk(a, b, r.bulkLossy.Load()) && current.Load() == r && other.Load() == alt && l.bulkUsingSpare.CompareAndSwap(spare, !spare) {
						l.bulkSwitched.Store(now.UnixNano())
						return alt
					}
				}
			}
		}
		return r
	}
	if r := other.Load(); r != nil && r.ctx.Err() == nil {
		l.bulkSwitched.Store(time.Now().UnixNano())
		r.bulkRetired.Store(0)
		l.bulkUsingSpare.Store(!spare)
		return r
	}
	return nil
}

func (l *overlayLink) removeBulk(r *recordConnection) {
	if !l.bulk.CompareAndSwap(r, nil) {
		l.spare.CompareAndSwap(r, nil)
	}
}

// Track cumulative ACK progress, not successful writes into the local
// buffer. One loss or reordering episode alone never retires a socket.
type meshBulkProgress struct{ base meshSample }

func (p *meshBulkProgress) stalled(s meshSample, pending bool) bool {
	prev := p.base
	if !pending || s.rtt <= 0 || prev.at.IsZero() || s.bytes != prev.bytes || s.lost < prev.lost || !s.at.After(prev.at) {
		p.base = s
		if !pending || s.rtt <= 0 {
			p.base = meshSample{}
		}
		return false
	}
	return s.at.Sub(prev.at) >= min(4*time.Second, max(1500*time.Millisecond, 6*prev.rtt)) && s.lost > prev.lost
}

func (m *meshNetwork) watchBulkProgress(l *overlayLink, r *recordConnection, id string, secondary bool) {
	other := &l.spare
	if secondary {
		other = &l.bulk
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	var p meshBulkProgress
	var slow meshBulkSlow
	var confirmed meshSample
	for {
		select {
		case <-r.ctx.Done():
			return
		case now := <-tick.C:
			backup := other.Load()
			// A drained, persistently slow outbound-only lane may have a
			// stale congestion estimate. Refresh it in the background. Never
			// retire a lane carrying reverse traffic or the last live lane.
			if retired := r.bulkRetired.Load(); retired != 0 && now.Sub(time.Unix(0, retired)) >= 10*time.Second && backup != nil && backup.ctx.Err() == nil && l.activeBulk() == backup && !r.bulkReceived.Load() {
				s, busy := meshTCPProgress(r, now)
				if s.rtt > 0 && !busy && l.activeBulk() == backup && r.bulkRetired.CompareAndSwap(retired, 0) {
					if other.Load() == backup && backup.ctx.Err() == nil && !r.bulkReceived.Load() && l.activeBulk() == backup {
						m.logLifecycle("bulk_refresh", id, "", "tcp", l, "drained_slow_standby", 0)
						l.removeBulk(r)
						r.finish(context.Canceled)
						return
					}
				}
			}
			if l.activeBulk() != r || now.Sub(time.Unix(0, l.bulkRecent.Load())) > 7*time.Second {
				confirmed = meshSample{}
				if l.preferDirect {
					r.bulkFast.Store(false)
				}
				slow = meshBulkSlow{}
				p = meshBulkProgress{}
				continue
			}
			s, pending := meshTCPProgress(r, now)
			// A one-way sender may have no incoming application data. Count
			// forward ACK progress on this authenticated socket, never queued bytes.
			if l.preferDirect {
				r.bulkFast.Store(meshFastDelivery(confirmed, s))
			}
			if l.preferDirect && confirmed.bytes > 0 && s.bytes > confirmed.bytes {
				l.sideProgress.Add(1)
			}
			confirmed = s
			if backup == nil || backup.ctx.Err() != nil {
				slow = meshBulkSlow{}
				p = meshBulkProgress{}
				continue
			}
			// Request a move. Only the FIFO writer can create a boundary
			// between the last old write and the first new one.
			move := slow.observe(s, pending)
			if slow.proven {
				r.bulkProven.Store(true)
			}
			if move && backup.bulkRetired.Load() == 0 && now.Sub(time.Unix(0, l.bulkSwitched.Load())) >= slow.cooldown() &&
				other.Load() == backup && backup.ctx.Err() == nil && l.activeBulk() == r {
				l.bulkMove.Store(&meshBulkMove{r, backup, now, id})
				slow = meshBulkSlow{}
			}
			if p.stalled(s, pending) && other.Load() == backup && backup.ctx.Err() == nil && l.activeBulk() == r {
				m.logLifecycle("bulk_stall", id, "", "tcp", l, "unacknowledged_retransmission", now.Sub(p.base.at).Milliseconds())
				l.removeBulk(r)
				r.finish(os.ErrDeadlineExceeded)
				return
			}
		}
	}
}

// A path can keep making tiny ACK advances while several seconds of data
// accumulate. Require two complete backlogged intervals, with enough
// segments to price retransmissions. A slow application is not a failure.
// Shorten the guard only for two consecutive very slow, lossy
// samples. Never bounce back to a still-retired socket.
func (w *meshBulkSlow) cooldown() time.Duration {
	if w.severe >= 2 {
		return 12 * time.Second
	}
	return 30 * time.Second
}

type meshBulkSlow struct {
	severe int
	proven bool
	start  meshSample
	bad    int
}

func (w *meshBulkSlow) observe(s meshSample, pending bool) bool {
	if !pending || s.rtt < 100*time.Millisecond {
		*w = meshBulkSlow{}
		return false
	}
	b := w.start
	elapsed := s.at.Sub(b.at)
	if b.at.IsZero() || elapsed <= 0 || elapsed > 4*time.Second || s.bytes < b.bytes || s.sent < b.sent || s.lost < b.lost {
		*w = meshBulkSlow{start: s}
		return false
	}
	if elapsed < 3*time.Second {
		return false
	}
	w.start = s
	n := s.sent - b.sent
	rate := float64(s.bytes-b.bytes) / elapsed.Seconds()
	if rate >= 768*1024 {
		w.proven = true
	}
	if n >= 32 && (s.lost-b.lost)*10 >= n && rate < 384*1024 {
		w.severe++
	} else {
		w.severe = 0
	}
	if n < 32 || (s.lost-b.lost)*20 < n || rate >= 480*1024 {
		w.bad = 0
		return false
	}
	w.bad++
	return w.bad >= 2
}

// TCP_NOTSENT_LOWAT limits unsent bytes, not the flight window. On
// impaired paths budget about two RTTs of actual ACK progress, rounded
// up to 128 KiB steps. Application writes can run ahead of delivery.
func meshBulkBudget(deep, lossy bool, prev, s meshSample) int {
	if lossy && s.bytes >= prev.bytes && s.at.Sub(prev.at) >= time.Second {
		rate := float64(s.bytes-prev.bytes) / s.at.Sub(prev.at).Seconds()
		// Avoid seconds of unsent backlog during a retransmission burst.
		// Bound only impaired, slow streams, never the in-flight BDP.
		if rate < 1400*1024 && s.sent > prev.sent && s.lost >= prev.lost && (s.lost-prev.lost)*10 >= s.sent-prev.sent {
			return min(192, max(64, int(rate*s.rtt.Seconds()/65536+1)*64)) << 10
		}
		const step = 128 << 10
		return min(3, max(2, int(rate*2*s.rtt.Seconds()/step)+1)) * step
	}
	if deep {
		return 768 << 10
	}
	return meshBulkLow
}

// A request is valid only for the exact pair of authenticated sockets.
// No forced migration on expiry: a blackholed socket is handled by the
// progress watchdog independently of this orderly handoff.
type meshBulkMove struct {
	from, to *recordConnection
	at       time.Time
	peer     string
}

func (l *overlayLink) drainBulk(m *meshBulkMove, spare bool) bool {
	start := time.Now()
	a, pending := meshTCPProgress(m.from, start)
	b, busy := meshTCPProgress(m.to, start)
	if a.rtt <= 0 || b.rtt <= 0 || busy || m.to.ctx.Err() != nil {
		return false
	}
	budget := min(1200*time.Millisecond, max(350*time.Millisecond, 5*a.rtt))
	if m.from.bulkLossy.Load() && !m.from.bulkProven.Load() {
		budget = min(1600*time.Millisecond, 8*a.rtt)
	}
	if pending {
		tick := time.NewTicker(15 * time.Millisecond)
		defer tick.Stop()
		for pending {
			select {
			case <-m.from.ctx.Done():
				return false
			case <-m.to.ctx.Done():
				return false
			case now := <-tick.C:
				if now.Sub(start) >= budget || len(l.queue) >= l.bulkLimit()*3/4 {
					log.Printf("mesh bulk defer peer=%q wait_ms=%d depth=%d", m.peer, time.Since(start).Milliseconds(), len(l.queue))
					return false
				}
				a, pending = meshTCPProgress(m.from, now)
				if a.rtt <= 0 {
					return false
				}
			}
		}
	}
	target := l.spare.Load()
	if spare {
		target = l.bulk.Load()
	}
	if target != m.to || l.activeBulk() != m.from || m.to.ctx.Err() != nil || m.from.ctx.Err() != nil || !l.bulkUsingSpare.CompareAndSwap(spare, !spare) {
		return false
	}
	m.to.bulkRetired.Store(0)
	m.from.bulkRetired.Store(time.Now().UnixNano())
	l.bulkSwitched.Store(time.Now().UnixNano())
	log.Printf("mesh bulk handoff peer=%q spare=%t drain_ms=%d depth=%d", m.peer, !spare, time.Since(start).Milliseconds(), len(l.queue))
	return true
}

// Optional symmetric affinity for one pair of node IDs, set at build time
// with -X or overridden by SGATE_MESH_DIRECT_PAIR on both endpoints.
var meshDirectPair string

func meshPreferDirect(local, peer string) bool {
	pair, ok := os.LookupEnv("SGATE_MESH_DIRECT_PAIR")
	if !ok {
		pair = meshDirectPair
	}
	a, b, ok := strings.Cut(pair, ",")
	return ok && a != "" && b != "" && a != b && ((local == a && peer == b) || (local == b && peer == a))
}

func (l *overlayLink) laneWriteTimeout(r *recordConnection) time.Duration {
	if !l.preferDirect || !l.bulkStandby {
		return r.bulkWriteTimeout()
	}
	other := l.spare.Load()
	if other == r {
		other = l.bulk.Load()
	}
	// Let the last lane span multiple RTOs. With a spare, the independent
	// ACK watchdog can retire an unresponsive sender before this deadline.
	if other == nil || other.ctx.Err() != nil {
		return 8 * time.Second
	}
	return 5 * time.Second
}

// One additional bounded WAN burst only with recent proof of at least
// 2 MiB/s of ACK progress. A stall closes admission, never evicts packets.
func meshFastDelivery(prev, s meshSample) bool {
	d := s.at.Sub(prev.at)
	return prev.bytes > 0 && d >= 250*time.Millisecond && d <= time.Second && s.bytes > prev.bytes && s.bytes-prev.bytes >= uint64(d)*(2<<20)/uint64(time.Second)
}
