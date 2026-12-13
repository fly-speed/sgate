package vpn

import (
	"encoding/binary"
	"testing"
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
