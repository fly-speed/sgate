package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func queuedTCP(port uint16) *overlayPacket {
	p := new(overlayPacket)
	p.n = copy(p.data[:], meshTCPPacket("10.77.3.1", "10.77.4.1", 1))
	binary.BigEndian.PutUint16(p.data[20:], 8000)
	binary.BigEndian.PutUint16(p.data[22:], port)
	return p
}

func TestMeshTCPRoundRobin(t *testing.T) {
	q := newMeshTCPQueue()
	a, b, c, d, e := queuedTCP(1), queuedTCP(1), queuedTCP(1), queuedTCP(2), queuedTCP(2)
	for _, p := range []*overlayPacket{a, b, c, d, e} {
		q.push(p)
	}
	var out [2]*overlayPacket
	if q.pop(out[:]) != 2 || out[0] != a || out[1] != d {
		t.Fatal("short flow stuck behind bulk")
	}
	if q.pop(out[:]) != 2 || out[0] != b || out[1] != e {
		t.Fatal("flow order lost")
	}
	if q.pop(out[:]) != 1 || out[0] != c || len(q.flows) != 0 || q.tail != nil {
		t.Fatal("flow not removed")
	}
}

func TestMeshTCPAdmission(t *testing.T) {
	q := newMeshTCPQueue()
	bulk := queuedTCP(1)
	for range meshTCPQueueSize {
		if q.push(queuedTCP(1)) == 0 {
			t.Fatal("early drop")
		}
	}
	if q.push(bulk) != 0 {
		t.Fatal("bulk consumed reserve")
	}
	for i := range meshTCPReserve {
		if q.push(queuedTCP(uint16(i+2))) == 0 {
			t.Fatal("missing reserve")
		}
	}
	if q.push(queuedTCP(100)) != 0 {
		t.Fatal("unbounded queue")
	}
}

func TestMeshTCPWakeAndUnlink(t *testing.T) {
	q := newMeshTCPQueue()
	var out [1]*overlayPacket
	for range 10 {
		if q.pop(out[:]) != 0 {
			t.Fatal("expected empty queue")
		}
		q.push(queuedTCP(1))
		q.push(queuedTCP(1))
		select {
		case <-q.ready:
		default:
			t.Fatal("missed wakeup")
		}
		for range 2 {
			if q.pop(out[:]) != 1 || out[0].next != nil {
				t.Fatal("retained a queued packet")
			}
		}
	}
}

func TestMeshRelayOwnsQueuedCopy(t *testing.T) {
	l := &overlayLink{ctx: context.Background(), meshTCP: &meshTCPStream{queue: newMeshTCPQueue()}}
	b := queuedTCP(12)
	p := b.data[:b.n]
	p[8] = 2
	orig := bytes.Clone(p)
	if !l.sendPacket(p, true) || !bytes.Equal(p, orig) {
		t.Fatal("mutated borrowed packet")
	}
	clear(p)
	var packets [1]*overlayPacket
	if l.meshTCP.queue.pop(packets[:]) != 1 {
		t.Fatal("missing packet")
	}
	defer overlayPackets.Put(packets[0])
	want := make([]byte, len(p))
	meshTransitPacket(want, orig)
	if !bytes.Equal(want, packets[0].data[:packets[0].n]) {
		t.Fatal("queued transit packet changed")
	}
	if l.sendPacket(want, true) {
		t.Fatal("expired TTL")
	}
}

func TestMeshStandingQueue(t *testing.T) {
	for _, ecn := range []byte{0, 1, 2} {
		s := &meshTCPStream{queue: newMeshTCPQueue()}
		for i := 0; i < 100; i++ {
			p := queuedTCP(1)
			p.n = 1200
			p.data[1] = ecn
			p.data[33] = 0x10
			binary.BigEndian.PutUint16(p.data[2:], 1200)
			binary.BigEndian.PutUint16(p.data[10:], 0)
			binary.BigEndian.PutUint16(p.data[10:], testChecksum(p.data[:20]))
			s.queue.push(p)
			p.queuedAt = time.Now().Add(-time.Second)
		}
		var out [24]*overlayPacket
		if n := s.queue.take(out[:], s); n != 4 {
			t.Fatalf("batch %d", n)
		}
		if ecn == 0 {
			if out[0].n != 1200 || out[0].data[1] != 0 || s.drops.Load() != 0 {
				t.Fatal("non-ECT packet modified")
			}
		} else if out[0].data[1]&3 != 3 || testChecksum(out[0].data[:20]) != 0 || s.ceMarks.Load() != 1 || s.drops.Load() != 0 {
			t.Fatal("bad CE mark")
		}
		if out[1].n == 0 || out[1].data[1] != ecn {
			t.Fatal("repeated signal")
		}
	}
}

func TestMeshBoundedShortPriority(t *testing.T) {
	q := newMeshTCPQueue()
	for range 80 {
		q.push(queuedTCP(1))
	}
	a, b := queuedTCP(2), queuedTCP(3)
	a.n, b.n = 40, 40
	q.push(a)
	q.push(b)
	var out [24]*overlayPacket
	if n := q.take(out[:], &meshTCPStream{}); n != 4 || out[0] != a || out[1] == b || out[2] != b {
		t.Fatal("bounded priority", n)
	}
}
func TestMeshDrainBudget(t *testing.T) {
	for _, tt := range []struct {
		rate   int64
		shared bool
		want   int64
	}{{100000, true, 96 << 10}, {100000, false, 128 << 10}, {1000000, true, 400000}} {
		if got := meshDrainBudget(tt.rate, time.Second, tt.shared); got != tt.want {
			t.Fatal(got)
		}
	}
}

func TestMeshLocalBulkQuantum(t *testing.T) {
	for _, transit := range []bool{false, true} {
		q := newMeshTCPQueue()
		for range 80 {
			p := queuedTCP(1)
			p.n = 1280
			p.transit = transit
			q.push(p)
			p.queuedAt = time.Now().Add(-time.Second)
		}
		var out [24]*overlayPacket
		want := 16
		if transit {
			want = 4
		}
		if n := q.take(out[:], &meshTCPStream{largeBatch: true}); n != want {
			t.Fatal(n, want)
		}
	}
}
