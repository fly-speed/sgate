package vpn

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// Both authenticated TCP sockets belong to one logical link. Keep sequence
// numbers and the receive window across repairs of either individual socket.
type meshReplica struct {
	backup atomic.Pointer[meshInteractive]
	tx     sync.Mutex
	next   uint64
	credit time.Duration
	last   time.Time
	rx     sync.Mutex
	high   uint64
	seen   [2048]uint64
}

// Called under the primary queue lock. The backup never calls back into the
// primary. At most 50 additional packets/s, with an eight-packet burst.
func (r *meshReplica) copyPacket(p *overlayPacket, now time.Time) {
	s := r.backup.Load()
	if s == nil {
		return
	}
	r.tx.Lock()
	defer r.tx.Unlock()
	const interval = 20 * time.Millisecond
	r.credit = min(8*interval, r.credit+min(8*interval, now.Sub(r.last)))
	r.last = now
	if r.credit < interval {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.queue) >= cap(s.queue) {
		return
	}
	r.next++
	r.credit -= interval
	b := overlayPackets.Get().(*overlayPacket)
	b.n = p.n
	copy(b.data[:b.n], p.data[:p.n])
	b.copyID = r.next
	p.copyID = r.next
	s.queue <- b
}

// A malformed trailer cannot consume sequence numbers. Single-copy packets
// retain the original wire format. An old copy must never become new again.
func (r *meshReplica) decode(p []byte) ([]byte, bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(p[2:4]))
	if n < 20 || n > 768 {
		return nil, false
	}
	if n == len(p) {
		return p, true
	}
	if n+9 != len(p) || p[n] != 0xf1 {
		return nil, false
	}
	id := binary.BigEndian.Uint64(p[n+1:])
	r.rx.Lock()
	defer r.rx.Unlock()
	slot := &r.seen[id%uint64(len(r.seen))]
	if id == 0 || *slot == id || id < r.high && r.high-id >= uint64(len(r.seen)) {
		return nil, false
	}
	r.high = max(id, r.high)
	*slot = id
	return p[:n:n], true
}
