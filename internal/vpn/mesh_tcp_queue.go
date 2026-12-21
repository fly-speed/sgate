package vpn

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// Each active IPv4 TCP four-tuple gets one turn per round. A stable lane
// carries each flow, preserving the wire format and per-flow order.
const meshTCPReserve = 64

type meshFlowKey [12]byte
type meshFlow struct {
	key        meshFlowKey
	head, last *overlayPacket
	next       *meshFlow
	depth      int
	nextSignal time.Time
}

type meshTCPQueue struct {
	mu          sync.Mutex
	shared      *atomic.Int32
	windows     map[meshFlowKey]*meshWindow
	limited     uint64
	wanPressure atomic.Bool
	flows       map[meshFlowKey]*meshFlow
	tail        *meshFlow // circular list, tail.next is the next flow to serve
	count       int
	spare       *meshFlow // one drained flow per lane, never shared between queues
	waiting     bool
	priority    bool // one new flow per dequeue round
	ready       chan struct{}
}

func newMeshTCPQueue() *meshTCPQueue {
	return &meshTCPQueue{flows: make(map[meshFlowKey]*meshFlow), ready: make(chan struct{}, 1)}
}

func meshTCPKey(p []byte) (k meshFlowKey) {
	if len(p) < 20 {
		return
	}
	copy(k[:8], p[12:20])
	h := int(p[0]&15) * 4
	if h >= 20 && len(p) >= h+4 && binary.BigEndian.Uint16(p[6:8])&0x3fff == 0 {
		copy(k[8:], p[h:h+4])
	}
	return
}

func (q *meshTCPQueue) push(p *overlayPacket) int {
	k := meshTCPKey(p.data[:p.n])
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.pushLocked(p, k, time.Now())
}

func (q *meshTCPQueue) pushLocked(p *overlayPacket, k meshFlowKey, now time.Time) int {
	if len(q.windows) != 0 {
		q.confirmWindow(p.data[:p.n], k)
	}
	// The common case is one active bulk flow. The tail already
	// identifies it, so avoid a hash-table lookup for each segment.
	f := q.tail
	if f == nil || f.key != k {
		f = q.flows[k]
	}
	// Reserve limited admission for newly active flows even at bulk saturation.
	depth := q.count + 1
	if q.shared != nil {
		depth = int(q.shared.Add(1))
	}
	if depth > meshTCPQueueSize && (f != nil || depth > meshTCPQueueSize+meshTCPReserve) {
		if q.shared != nil {
			q.shared.Add(-1)
		}
		return 0
	}
	if f == nil {
		f, q.spare = q.spare, nil
		if f == nil {
			f = new(meshFlow)
		}
		f.key = k
		q.flows[k] = f
		if q.tail == nil {
			f.next = f
		} else {
			f.next = q.tail.next
			q.tail.next = f
		}
		// Leave the new flow at the head once per busy round. Subsequent
		// arrivals append at the tail, so an opener flood cannot starve bulk.
		if q.count >= 32 && !q.priority && p.n <= 512 {
			q.priority = true
		} else {
			q.tail = f
		}
	}
	// Intrusive FIFO keeps admission O(1), even with thousands of queued packets.
	if f.last == nil {
		f.head = p
	} else {
		f.last.next = p
	}
	f.last = p
	f.depth++
	p.queuedAt = now
	q.count++
	if q.waiting {
		q.waiting = false
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
	return depth
}

func (q *meshTCPQueue) pop(out []*overlayPacket) int {
	return q.take(out, nil)
}

func (q *meshTCPQueue) state() (int, int64, uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.tail == nil {
		return 0, 0, q.limited
	}
	return q.count, time.Since(q.tail.next.head.queuedAt).Microseconds(), q.limited
}

func (q *meshTCPQueue) take(out []*overlayPacket, stream *meshTCPStream) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	// Only the single sender waits. Arm under the same lock as push so
	// a packet arriving between an empty pop and the select cannot be missed.
	if q.count == 0 {
		q.waiting = true
		return 0
	}
	n := min(q.count, len(out))
	if n >= 2 || q.count == 1 {
		q.priority = false
	}
	var now time.Time
	if stream != nil && q.count >= 64 {
		now = time.Now()
		if q.tail.next.head.n <= 512 || now.Sub(q.tail.next.head.queuedAt) > 40*time.Millisecond {
			// Revisit the fair scheduler before another long blocking stream write.
			head := q.tail.next.head
			if stream.largeBatch && !head.transit && head.n >= 1000 && len(q.flows) == 1 {
				// Feed GSO without creating a large blocking write on relays.
				n = min(n, 16)
			} else {
				n = min(n, 4)
			}
		}
	}
	for i := 0; i < n; i++ {
		f := q.tail.next
		out[i] = f.head
		f.depth--
		if stream != nil && f.depth >= 64 && !now.Before(f.nextSignal) {
			age := now.Sub(f.head.queuedAt)
			if age >= 150*time.Millisecond && f.signal(stream) {
				f.nextSignal = now.Add(max(750*time.Millisecond, 2*age))
			}
		}
		f.head = f.head.next
		out[i].next = nil
		if f.head != nil {
			q.tail = f
			continue
		}
		delete(q.flows, f.key)
		if f == q.tail {
			q.tail = nil
		} else {
			q.tail.next = f.next
		}
		if q.spare == nil {
			*f = meshFlow{}
			q.spare = f
		}
	}
	q.count -= n
	if q.shared != nil {
		q.shared.Add(-int32(n))
	}
	return n
}

// Signal a standing backlog to the originating TCP stack before it fills
// the hard queue. Only signal large, unfragmented data on this flow.
func (f *meshFlow) signal(s *meshTCPStream) bool {
	p := f.head.data[:f.head.n]
	if len(p) < 1000 || p[0] != 0x45 || p[9] != 6 || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 || p[33]&^byte(8) != 0x10 {
		return false
	}
	switch p[1] & 3 {
	case 0, 3:
		return false // Never force inner TCP retransmissions.
	case 1, 2:
		old := binary.BigEndian.Uint16(p)
		p[1] |= 3
		sum := uint32(^binary.BigEndian.Uint16(p[10:])) + uint32(^old) + uint32(binary.BigEndian.Uint16(p))
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(p[10:], ^uint16(sum))
		s.ceMarks.Add(1)
	}
	return true
}
