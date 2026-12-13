package vpn

import (
	"encoding/binary"
	"sync"
)

// Each active IPv4 TCP four-tuple gets one turn per round. A single stream
// still carries the records, preserving the wire format and per-flow order.
const meshTCPReserve = 64

type meshFlowKey [12]byte
type meshFlow struct {
	key        meshFlowKey
	head, last *overlayPacket
	next       *meshFlow
}

type meshTCPQueue struct {
	mu      sync.Mutex
	flows   map[meshFlowKey]*meshFlow
	tail    *meshFlow // circular list, tail.next is the next flow to serve
	count   int
	waiting bool
	ready   chan struct{}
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
	f := q.flows[k]
	// Reserve limited admission for newly active flows even at bulk saturation.
	if q.count >= meshTCPQueueSize && (f != nil || q.count >= meshTCPQueueSize+meshTCPReserve) {
		return 0
	}
	if f == nil {
		f = &meshFlow{key: k}
		q.flows[k] = f
		if q.tail == nil {
			f.next = f
		} else {
			f.next = q.tail.next
			q.tail.next = f
		}
		q.tail = f
	}
	// Intrusive FIFO keeps admission O(1), even with thousands of queued packets.
	if f.last == nil {
		f.head = p
	} else {
		f.last.next = p
	}
	f.last = p
	q.count++
	if q.waiting {
		q.waiting = false
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
	return q.count
}

func (q *meshTCPQueue) pop(out []*overlayPacket) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	// Only the single sender waits. Arm under the same lock as push so
	// a packet arriving between an empty pop and the select cannot be missed.
	if q.count == 0 {
		q.waiting = true
		return 0
	}
	n := min(q.count, len(out))
	for i := 0; i < n; i++ {
		f := q.tail.next
		out[i] = f.head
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
	}
	q.count -= n
	return n
}
