package vpn

import (
	"encoding/binary"
	"time"
)

// Track relayed downloads and direct peer requests to local services. All state belongs to
// the downstream link and is protected by its queue lock. Forgetting a
// flow restores the receiver's ordinary window.
type meshWindow struct {
	sample         time.Time
	base           uint32
	rate           int64
	syn, ack, edge uint32
	shift          uint8
	active, seen   bool
	expires        time.Time
	budget         int64
	nextProbe      time.Time
}

func meshWindowScale(p []byte) (uint8, bool) {
	n := 20 + int(p[32]>>4)*4
	if n != len(p) || n < 40 {
		return 0, false
	}
	var scale uint8
	found := false
	for i := 40; i < n; {
		kind := p[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+2 > n {
			return 0, false
		}
		size := int(p[i+1])
		if size < 2 || i+size > n {
			return 0, false
		}
		switch kind {
		case 3:
			if found || size != 3 || p[i+2] > 14 {
				return 0, false
			}
			scale, found = p[i+2], true
		case 2, 4, 8:
			if (kind == 2 && size != 4) || (kind == 4 && size != 2) || (kind == 8 && size != 10) {
				return 0, false
			}
		default:
			return 0, false
		}
		i += size
	}
	return scale, found
}

func (q *meshTCPQueue) confirmWindow(p []byte, k meshFlowKey) {
	if len(q.windows) == 0 || len(p) < 40 || p[0] != 0x45 || p[33]&0x3f != 0x12 {
		return
	}
	w := q.windows[k]
	if w == nil || w.active {
		return
	}
	if _, ok := meshWindowScale(p); !ok || binary.BigEndian.Uint32(p[28:]) != w.syn+1 {
		delete(q.windows, k)
		return
	}
	w.active = true
}

// Observe the reverse direction before forwarding or delivery to TUN. Never
// increase a window, move the advertised right edge backwards, or change
// data, SACK, zero-window, signed or fragmented packets.
func (q *meshTCPQueue) limitWindow(p []byte) {
	q.limitWindowRTT(p, 0)
}

// Only direct host downloads have an end-to-end outer RTT estimate.
// Relays keep their larger allowance for the unobserved upstream hops.
func (q *meshTCPQueue) limitWindowRTT(p []byte, rtt time.Duration) {
	q.feedback(p, rtt, nil)
}

// Track SYN even before loss is measurable. Keep the state across a
// data-socket replacement, but never share it across mesh sessions.
func (l *overlayLink) limitBulkACK(p []byte) {
	l.bulkWindows.feedback(p, 0, l)
}

func (q *meshTCPQueue) feedback(p []byte, rtt time.Duration, bulk *overlayLink) {
	if len(p) < 40 || p[0] != 0x45 || p[9] != 6 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return
	}
	var k meshFlowKey
	copy(k[:4], p[16:20])
	copy(k[4:8], p[12:16])
	copy(k[8:10], p[22:24])
	copy(k[10:], p[20:22])
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	w := q.windows[k]
	if p[33]&0x3f == 2 {
		delete(q.windows, k)
		shift, ok := meshWindowScale(p)
		if !ok || shift < 3 {
			return
		}
		if q.windows == nil {
			q.windows = make(map[meshFlowKey]*meshWindow)
		}
		if len(q.windows) >= 1024 {
			// Evict one entry in constant time. Old connections then
			// pass through without throttling.
			for key := range q.windows {
				delete(q.windows, key)
				break
			}
		}
		q.windows[k] = &meshWindow{syn: binary.BigEndian.Uint32(p[24:]), shift: shift, expires: now.Add(30 * time.Second)}
		return
	}
	if w == nil {
		return
	}
	if p[33]&5 != 0 || now.After(w.expires) {
		delete(q.windows, k)
		return
	}
	if !w.active || p[33]&16 == 0 {
		return
	}
	ack := binary.BigEndian.Uint32(p[28:])
	if w.seen && int32(ack-w.ack) < 0 {
		return
	}
	w.expires = now.Add(30 * time.Second)
	unit := uint32(1) << w.shift
	old := binary.BigEndian.Uint16(p[34:])
	offered := uint32(old) * unit
	next := offered
	if meshACKBatchable(p) {
		w.updateRate(now, ack)
		if bulk != nil {
			// Protect the shared FIFO before the kernel releases another
			// window. Leave room for retransmits and competing flows.
			if bulk.bulkImpaired.Load() {
				w.budget = 1024 << 10
				if len(bulk.queue) >= 6*queueSize {
					w.budget = 512 << 10
					w.nextProbe = now.Add(time.Second)
				} else if now.Before(w.nextProbe) {
					w.budget = 512 << 10
				}
			} else {
				w.budget = 0
			}
		} else {
			minDepth := 32
			threshold := 100 * time.Millisecond
			if rtt > 0 {
				threshold = min(threshold, max(40*time.Millisecond, rtt))
				if w.rate >= 800<<10 && len(q.flows) == 1 {
					threshold = min(threshold, max(20*time.Millisecond, rtt/2))
					// At about 1 MiB/s, 24 full records already represent
					// a half-RTT of local queueing on a 50 ms path.
					minDepth = 24
				}
			}
			if f := q.flows[k]; f != nil && f.depth >= minDepth && now.Sub(f.head.queuedAt) >= threshold {
				// Queue depth divided by head age overestimates the drain
				// rate while the backlog grows. Prefer cumulative delivery.
				if rtt > 0 {
					rate := w.rate
					if rate == 0 {
						rate = int64(f.depth) * int64(f.head.n) * int64(time.Second) / int64(now.Sub(f.head.queuedAt))
					}
					shared := len(q.flows) > 1
					w.budget = meshDirectBudget(rate, rtt, shared, w.rate > 0)
					// Avoid freezing slow start at a small cwnd before the
					// first ACK-rate sample. Never extend the peer's window.
					if elapsed := now.Sub(w.sample); w.rate == 0 && !shared && elapsed >= 100*time.Millisecond && elapsed < 500*time.Millisecond &&
						int64(ack-w.base)*int64(time.Second) >= int64(elapsed)*(800<<10) {
						w.budget = max(w.budget, 512<<10)
					}
				} else if w.rate > 0 {
					w.budget = meshDrainBudget(w.rate, now.Sub(f.head.queuedAt), len(q.flows) > 1)
				} else {
					age := now.Sub(f.head.queuedAt)
					w.budget = max(160<<10, int64(f.depth)*1500*int64(400*time.Millisecond)/int64(age))
				}
				w.nextProbe = now.Add(500 * time.Millisecond)
			} else if w.budget != 0 && now.After(w.nextProbe) {
				// Probe for headroom rather than exposing the entire receive
				// buffer at once. An idle flow resumes without a stale cap.
				if now.Sub(w.nextProbe) > time.Second || w.budget >= int64(offered) {
					w.budget = 0
				} else {
					w.budget += w.budget / 4
					w.nextProbe = now.Add(250 * time.Millisecond)
				}
			}
		}
		target := w.budget
		// A large advertised right edge cannot be pulled back once the
		// queue fills. On long direct links, start with enough credit for
		// a 1 MiB/s download and grow with measured cumulative ACKs.
		// This ceiling never replaces a tighter backlog budget.
		if bulk == nil && rtt >= 120*time.Millisecond {
			span := min(2*time.Second, 3*rtt)
			ceiling := max(int64(512<<10), min(w.rate, 1<<30)*int64(span)/int64(time.Second))
			// Bound ACK bursts before a lossy reliable stream builds a deep
			// queue. Keep bandwidth headroom and never retract an advertised edge.
			if q.wanPressure.Load() {
				ceiling = max(int64(384<<10), min(w.rate, 1<<30)*int64(min(2*time.Second, 2*rtt+rtt/2))/int64(time.Second))
			}
			if target == 0 || ceiling < target {
				target = ceiling
			}
		}
		if target > 0 {
			if w.seen {
				target = max(target, int64(int32(w.edge-ack)))
			}
			if target < int64(offered) {
				next = (uint32(target) + unit - 1) / unit * unit
			}
		}
	}
	w.seen, w.ack, w.edge = true, ack, ack+next
	if next >= offered {
		return
	}
	value := uint16(next / unit)
	sum := uint32(^binary.BigEndian.Uint16(p[36:])) + uint32(^old) + uint32(value)
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[34:], value)
	binary.BigEndian.PutUint16(p[36:], ^uint16(sum))
	q.limited++
	if bulk != nil {
		bulk.bulkClamps.Add(1)
	}
}

// Use windows of at least half a second to smooth ACK compression.
// Sequence numbers wrap modulo 2^32. Ignore large gaps after idle periods.
func (w *meshWindow) updateRate(now time.Time, ack uint32) {
	elapsed := now.Sub(w.sample)
	if elapsed < 500*time.Millisecond {
		return
	}
	delta := ack - w.base
	if elapsed > 2*time.Second || delta > 1<<30 {
		w.rate = 0
	} else if delta > 0 {
		rate := int64(delta) * int64(time.Second) / int64(elapsed)
		if w.rate == 0 {
			w.rate = rate
		} else {
			w.rate = (3*w.rate + rate) / 4
		}
	}
	w.base, w.sample = ack, now
}

// Keep room for in-flight data while bounding each backlogged flow's
// contribution. A slow flow sharing a queue needs less than a lone download.
func meshDrainBudget(rate int64, age time.Duration, shared bool) int64 {
	if age < 250*time.Millisecond {
		return max(160<<10, rate/2)
	}
	floor := int64(128 << 10)
	if shared {
		floor = 96 << 10
	}
	return max(floor, rate*2/5)
}

// Keep several RTTs of transmission credit for loss recovery while avoiding
// persistent local queues. Cap both the delay target and the cold-start rate.
func meshDirectBudget(rate int64, rtt time.Duration, shared, measured bool) int64 {
	floor := int64(160 << 10)
	if shared {
		floor = 96 << 10
	}
	// For a single sustained download, shorter feedback reduces the
	// inner TCP RTT and lets Linux pace larger TSO segments per TUN read.
	// Retain the existing margin on slow or shared links.
	span := min(400*time.Millisecond, max(180*time.Millisecond, 4*rtt))
	if !shared && rate >= 800<<10 {
		floor = 120 << 10
		margin := rtt / 2
		// Once ACKs establish the delivery rate, bound the extra
		// margin to one pacing interval instead of half an RTT.
		if measured {
			margin = min(margin, 10*time.Millisecond)
		}
		span = min(400*time.Millisecond, max(110*time.Millisecond, 2*rtt+margin))
	}
	return max(floor, min(rate, 1<<30)*int64(span)/int64(time.Second))
}
