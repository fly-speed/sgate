package vpn

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// Keep IP packets in the fair scheduler until QUIC is ready to send them.
// Optional age expiry is disabled by default; short fixed deadlines can
// repeatedly discard TCP retransmissions on congested high-RTT paths.
const flowQuantum = 1500

type flowKey [13]byte
type queuedPacket struct {
	data []byte
	at   time.Time
}
type packetFlow struct {
	key     flowKey
	packets []queuedPacket
	head    int
	count   int
	deficit int
}
type packetQueue struct {
	mu     sync.Mutex
	flows  []*packetFlow
	free   []*packetFlow
	count  int
	ready  chan struct{}
	maxAge time.Duration
	live   *LiveSettings
}

func newPacketQueue(maxAge time.Duration, live ...*LiveSettings) *packetQueue {
	q := &packetQueue{
		flows: make([]*packetFlow, 0, queueSize),
		free:  make([]*packetFlow, 0, queueSize),
		ready: make(chan struct{}, 1), maxAge: maxAge,
	}
	if len(live) > 0 {
		q.live = live[0]
	}
	return q
}
func packetFlowKey(p []byte) (key flowKey) {
	if len(p) < 20 {
		return
	}
	copy(key[:8], p[12:20])
	key[8] = p[9]
	ihl := int(p[0]&15) * 4
	// All fragments of an IPv4 datagram use the same address/protocol bucket.
	if ihl < 20 || ihl > len(p) || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
		return
	}
	switch p[9] {
	case 6, 17:
		if len(p) >= ihl+4 {
			copy(key[9:], p[ihl:ihl+4])
		}
	case 1:
		if len(p) >= ihl+8 {
			key[9] = p[ihl]
			key[10] = p[ihl+1]
			copy(key[11:], p[ihl+4:ihl+6])
		}
	}
	return
}
func storeMax(v *atomic.Uint64, n uint64) {
	for old := v.Load(); n > old; old = v.Load() {
		if v.CompareAndSwap(old, n) {
			return
		}
	}
}

// Each flow owns a reusable ring. Empty flows are recycled in a bounded cache;
// packet payload ownership still transfers to the caller of pop.
func (f *packetFlow) front() queuedPacket { return f.packets[f.head] }
func (f *packetFlow) take() queuedPacket {
	p := f.front()
	f.packets[f.head] = queuedPacket{}
	f.head = (f.head + 1) % len(f.packets)
	f.count--
	return p
}
func (f *packetFlow) put(p queuedPacket) {
	if f.count == len(f.packets) {
		ring := make([]queuedPacket, max(4, min(queueSize, 2*len(f.packets))))
		for i := 0; i < f.count; i++ {
			ring[i] = f.packets[(f.head+i)%len(f.packets)]
		}
		f.packets, f.head = ring, 0
	}
	f.packets[(f.head+f.count)%len(f.packets)] = p
	f.count++
}
func (q *packetQueue) recycle(f *packetFlow) {
	f.key, f.head, f.deficit = flowKey{}, 0, 0
	q.free = append(q.free, f)
}
func (q *packetQueue) dropHead(f *packetFlow, stats *Stats, expired bool) {
	f.take()
	q.count--
	stats.drops.Add(1)
	if expired {
		stats.queueExpired.Add(1)
	} else {
		stats.queueOverflow.Add(1)
	}
}
func (q *packetQueue) prune(now time.Time, stats *Stats) {
	maxAge := q.maxAge
	if q.live != nil {
		maxAge = q.live.Snapshot().QueueMaxAge
	}
	// Pop and overflow remove empty flows immediately. With expiry disabled
	// (the default), there is no need to scan all active flows on every packet.
	if maxAge <= 0 {
		return
	}
	active := q.flows[:0]
	for _, f := range q.flows {
		for maxAge > 0 && f.count > 0 && now.Sub(f.front().at) > maxAge {
			q.dropHead(f, stats, true)
		}
		if f.count > 0 {
			active = append(active, f)
		} else {
			q.recycle(f)
		}
	}
	clear(q.flows[len(active):])
	q.flows = active
}
func (q *packetQueue) push(packet []byte, now time.Time, stats *Stats) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prune(now, stats)
	key := packetFlowKey(packet)
	// Drop from the longest flow, allowing a new short flow to enter a full queue.
	if q.count >= queueSize {
		largestIndex := 0
		for i, f := range q.flows {
			if f.count > q.flows[largestIndex].count {
				largestIndex = i
			}
		}
		largest := q.flows[largestIndex]
		q.dropHead(largest, stats, false)
		if largest.count == 0 {
			q.removeFlow(largestIndex)
		}
	}
	var flow *packetFlow
	for _, f := range q.flows {
		if f.key == key {
			flow = f
			break
		}
	}
	if flow == nil {
		if n := len(q.free); n > 0 {
			flow = q.free[n-1]
			q.free[n-1] = nil
			q.free = q.free[:n-1]
		} else {
			flow = &packetFlow{}
		}
		flow.key = key
		q.flows = append(q.flows, flow)
	}
	wasEmpty := q.count == 0
	flow.put(queuedPacket{append([]byte(nil), packet...), now})
	q.count++
	storeMax(&stats.queuePeak, uint64(q.count))
	if wasEmpty {
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
}
func (q *packetQueue) len() int { q.mu.Lock(); defer q.mu.Unlock(); return q.count }
func (q *packetQueue) pop(now time.Time, stats *Stats) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prune(now, stats)
	return q.popLocked(now, stats, 0, 0)
}

// popBatch takes only already queued packets, in exactly the same DRR order as
// pop. A wire-byte budget bounds both head-of-line blocking and WSS message size.
// A packet that does not fit stays at the scheduler head, without re-enqueuing.
func (q *packetQueue) popBatch(dst [][]byte, now time.Time, stats *Stats, maxBytes, overhead int) [][]byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prune(now, stats)
	for len(dst) < cap(dst) && maxBytes > overhead {
		p := q.popLocked(now, stats, maxBytes, overhead)
		if p == nil {
			break
		}
		dst = append(dst, p)
		maxBytes -= len(p) + overhead
	}
	return dst
}
func (q *packetQueue) popLocked(now time.Time, stats *Stats, maxBytes, overhead int) []byte {
	for len(q.flows) > 0 {
		f := q.flows[0]
		if f.deficit < len(f.front().data) {
			f.deficit += flowQuantum
			copy(q.flows, q.flows[1:])
			q.flows[len(q.flows)-1] = f
			continue
		}
		if maxBytes > 0 && len(f.front().data)+overhead > maxBytes {
			return nil
		}
		packet := f.take()
		f.deficit -= len(packet.data)
		q.count--
		if f.count == 0 {
			q.removeFlow(0)
		}
		if wait := now.Sub(packet.at); wait > 0 {
			storeMax(&stats.queueWaitMax, uint64(wait))
		}
		return packet.data
	}
	return nil
}

func (q *packetQueue) removeFlow(index int) {
	f := q.flows[index]
	copy(q.flows[index:], q.flows[index+1:])
	q.flows[len(q.flows)-1] = nil
	q.flows = q.flows[:len(q.flows)-1]
	q.recycle(f)
}
