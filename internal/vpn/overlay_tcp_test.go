package vpn

import (
	"net"
	"testing"
	"time"
)

func TestReliablePeerQueueBackpressureAndCancellation(t *testing.T) {
	a, b := net.Pipe()
	c := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test stopped") })
	stats := &Stats{}
	l := newOverlayTransportLink(c, c.control, stats)
	l.direct = true
	l.tcpQueue = make(chan *overlayPacket, 1)
	p := ipPacket("10.77.0.2", "10.77.0.3", 1280)
	p[9] = 6
	if !l.send(p) {
		t.Fatal("initial TCP admission")
	}
	completed := make(chan bool, 1)
	go func() { completed <- l.send(p) }()
	select {
	case <-completed:
		t.Fatal("full reliable queue must apply backpressure")
	case <-time.After(20 * time.Millisecond):
	}
	// UDP has an independent queue and does not share TCP's admission lock.
	udp := ipPacket("10.77.0.2", "10.77.0.3", 80)
	if !l.send(udp) {
		t.Fatal("TCP backpressure blocked UDP")
	}
	overlayPackets.Put(<-l.queue)
	ack := tcpSYN(nil, false, 0x10, nil)
	if !l.send(ack) || len(l.queue) != 1 {
		t.Fatal("TCP data backpressure held a cumulative ACK")
	}
	overlayPackets.Put(<-l.queue)
	overlayPackets.Put(<-l.tcpQueue)
	select {
	case ok := <-completed:
		if !ok {
			t.Fatal("unsent suffix was not admitted after queue drain")
		}
	case <-time.After(time.Second):
		t.Fatal("TCP admission did not resume")
	}
	go func() { completed <- l.send(p) }()
	c.CloseWithError(0, "black-hole writer deadline")
	select {
	case ok := <-completed:
		if ok {
			t.Fatal("canceled admission must allow primary fallback")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled TCP admission leaked")
	}
	overlayPackets.Put(<-l.tcpQueue)
	if stats.Snapshot().DirectQueueDrops != 0 {
		t.Fatal("reliable backpressure discarded packets")
	}
}
