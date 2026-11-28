package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"
)

func queuePacket(port uint16, size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	p[9] = 6
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	copy(p[12:20], []byte{10, 77, 0, 2, 8, 8, 8, 8})
	binary.BigEndian.PutUint16(p[20:22], port)
	binary.BigEndian.PutUint16(p[22:24], 443)
	return p
}
func TestVPNQueueShortFlowEntersFullBulkQueue(t *testing.T) {
	q, s := newPacketQueue(0), &Stats{}
	now := time.Now()
	for n := 0; n < queueSize; n++ {
		q.push(queuePacket(1000, 1280), now, s)
	}
	short := queuePacket(2000, 60)
	q.push(short, now, s)
	found := false
	for n := 0; n < 3; n++ {
		p := q.pop(now.Add(time.Millisecond), s)
		if p != nil && packetFlowKey(p) == packetFlowKey(short) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("short flow waited behind the entire bulk queue")
	}
	if s.Snapshot().QueueOverflow != 1 || s.Snapshot().QueuePeak != queueSize {
		t.Fatal(s.Snapshot())
	}
}
func TestVPNQueueByteFairnessAndPerFlowOrder(t *testing.T) {
	q, s := newPacketQueue(0), &Stats{}
	now := time.Now()
	for n := 0; n < 32; n++ {
		large := queuePacket(1000, 1500)
		large[24] = byte(n)
		q.push(large, now, s)
		small := queuePacket(2000, 300)
		small[24] = byte(n)
		q.push(small, now, s)
	}
	bytes := map[uint16]int{}
	next := map[uint16]byte{}
	for n := 0; n < 30; n++ {
		p := q.pop(now, s)
		if p == nil {
			t.Fatal("queue emptied")
		}
		port := binary.BigEndian.Uint16(p[20:22])
		if p[24] != next[port] {
			t.Fatal("flow reordered")
		}
		next[port]++
		bytes[port] += len(p)
	}
	delta := bytes[1000] - bytes[2000]
	if delta < 0 {
		delta = -delta
	}
	if delta > flowQuantum {
		t.Fatal("byte unfair", bytes)
	}
}
func TestVPNQueueExpiryAndPacketOwnership(t *testing.T) {
	maxQueueAge := 250 * time.Millisecond
	q, s := newPacketQueue(maxQueueAge), &Stats{}
	now := time.Now()
	p := queuePacket(1000, 60)
	q.push(p, now, s)
	p[24] = 99
	if got := q.pop(now.Add(time.Millisecond), s); got[24] != 0 {
		t.Fatal("queued memory aliases caller")
	}
	q.push(p, now, s)
	if got := q.pop(now.Add(maxQueueAge+time.Nanosecond), s); got != nil || s.Snapshot().QueueExpired != 1 || q.len() != 0 {
		t.Fatal("stale packet sent", s.Snapshot())
	}
	q.push(p, now.Add(time.Second), s)
	if q.pop(now.Add(time.Second), s) == nil {
		t.Fatal("expiry blocked a fresh packet")
	}
}
func TestVPNQueueClassifierAndConcurrentBounds(t *testing.T) {
	a, b := queuePacket(1000, 60), queuePacket(2000, 60)
	if packetFlowKey(a) == packetFlowKey(b) {
		t.Fatal("TCP flows merged")
	}
	a[6] = 0x20
	b[7] = 1
	if packetFlowKey(a) != packetFlowKey(b) {
		t.Fatal("IP fragments classified using payload ports")
	}
	for n := 0; n < 20; n++ {
		packetFlowKey(a[:n])
	}
	q, s := newPacketQueue(0), &Stats{}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(port uint16) {
			defer wg.Done()
			for n := 0; n < 500; n++ {
				q.push(queuePacket(port, 60), time.Now(), s)
				if n%3 == 0 {
					q.pop(time.Now(), s)
				}
			}
		}(uint16(worker))
	}
	wg.Wait()
	if q.len() > queueSize || s.Snapshot().QueuePeak > queueSize {
		t.Fatal("queue unbounded")
	}
}
func TestVPNAdmissionWaitIsCancelableAndKeepsShortFlowSchedulable(t *testing.T) {
	flow := newDatagramFlow()
	flow.queued.Store(4)
	p := &peer{flow: flow, queue: newPacketQueue(0)}
	stats := &Stats{}
	now := time.Now()
	for n := 0; n < 30; n++ {
		p.queue.push(queuePacket(1000, 1280), now, stats)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.waitForAdmission(ctx, stats) }()
	await(t, "congestion admission", func() bool { return stats.admissionBlocked.Load() > 0 })
	select {
	case <-done:
		t.Fatal("admission ignored pending QUIC packets")
	default:
	}
	p.queue.push(queuePacket(2000, 60), now, stats)
	flow.sent.Add(1)
	flow.signal()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	found := false
	for n := 0; n < 3; n++ {
		if b := p.queue.pop(now, stats); binary.BigEndian.Uint16(b[20:22]) == 2000 {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("short flow was stranded while admission waited")
	}
	flow.queued.Store(flow.sent.Load() + 4)
	go func() { done <- p.waitForAdmission(ctx, stats) }()
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatal(err)
	}
}

func TestVPNFairQueueContinuousDuplexFragmentedPackets(t *testing.T) {
	server, cfg, remote := fixture(t, 4)
	local, _, _ := startClient(t, cfg)
	await(t, "authenticated VPN", func() bool { return cfg.Stats.Snapshot().Active == 1 })
	// Exceed the library's original 32-DATAGRAM FIFO repeatedly. Batches stay
	// below the intentional application queue limit, and consume both directions.
	for batch := 0; batch < 16; batch++ {
		out, in := make([][]byte, 8), make([][]byte, 8)
		for n := 0; n < 8; n++ {
			out[n] = ipPacket("10.77.0.2", "8.8.8.8", 1280)
			in[n] = ipPacket("8.8.8.8", "10.77.0.2", 1280)
			// A single inner flow in each direction verifies packet ordering.
			for _, p := range [][]byte{out[n], in[n]} {
				p[6] = 0
				p[7] = 0
				binary.BigEndian.PutUint16(p[20:22], 1000)
				binary.BigEndian.PutUint16(p[22:24], 443)
			}
			local.out <- out[n]
			remote.out <- in[n]
		}
		for n := 0; n < 8; n++ {
			receivePacket(t, remote, out[n])
			receivePacket(t, local, in[n])
		}
	}
	if cfg.Stats.Snapshot().Drops != 0 || server.cfg.Stats.Snapshot().Drops != 0 {
		t.Fatal("uncongested duplex dropped packets", cfg.Stats.Snapshot(), server.cfg.Stats.Snapshot())
	}
	server.mu.Lock()
	p := server.peers[cfg.ClientIP]
	server.mu.Unlock()
	if p.flow.pending() > 5 {
		t.Fatal("QUIC queue exceeded admission bound")
	}
}

func TestVPNQueueDefaultDoesNotExpireDuringCongestion(t *testing.T) {
	q, s := newPacketQueue(0), &Stats{}
	now := time.Now()
	for n := 0; n < queueSize; n++ {
		q.push(queuePacket(1000, 1280), now, s)
	}
	// A prolonged QUIC pause must not expire every TCP packet and force another
	// round of TCP retransmissions on top of outer congestion recovery.
	packet := q.pop(now.Add(3*time.Second), s)
	if packet == nil || s.Snapshot().QueueExpired != 0 || q.len() != queueSize-1 {
		t.Fatal("default queue still drops by age", s.Snapshot())
	}
	for n := 0; n < queueSize*2; n++ {
		q.push(queuePacket(2000, 60), now.Add(4*time.Second), s)
	}
	if q.len() != queueSize || s.Snapshot().QueuePeak > queueSize || s.Snapshot().QueueOverflow == 0 {
		t.Fatal("disabling expiry removed the capacity bound", s.Snapshot())
	}
}

func TestVPNQueueBatchMatchesDRROrderAndWireBudget(t *testing.T) {
	for _, limit := range []int{reliableBatchBytes, reliableTLSBatchBytes} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			q, reference, s := newPacketQueue(0), newPacketQueue(0), &Stats{}
			now := time.Now()
			for i := 0; i < queueSize; i++ {
				size := []int{1500, 300, 60}[i%3]
				packet := queuePacket(uint16(1000+i%3), size)
				packet[24] = byte(i)
				q.push(packet, now, s)
				reference.push(packet, now, &Stats{})
			}
			var storage [reliableBatchPackets][]byte
			for q.len() > 0 {
				batch := q.popBatch(storage[:0], now, s, limit, 3)
				if len(batch) == 0 {
					t.Fatal("batch made no progress")
				}
				size := 0
				for _, p := range batch {
					size += len(p) + 3
					if want := reference.pop(now, &Stats{}); !bytes.Equal(p, want) {
						t.Fatal("batch changed DRR order")
					}
				}
				if size > limit {
					t.Fatal("batch exceeds scheduler write budget", size)
				}
			}
			if reference.len() != 0 {
				t.Fatal("batch lost packets")
			}

		})
	}
}

func TestVPNQueueRingWrapExpiryAndBoundedReuse(t *testing.T) {
	q, s := newPacketQueue(time.Second), &Stats{}
	now := time.Now()
	for round := 0; round < 10; round++ {
		for i := 0; i < queueSize; i++ {
			p := queuePacket(1000, 60)
			p[24] = byte(i)
			q.push(p, now, s)
		}
		for i := 0; i < 32; i++ {
			if p := q.pop(now, s); p[24] != byte(i) {
				t.Fatal("ring reordered")
			}
		}
		for i := 64; i < 96; i++ {
			p := queuePacket(1000, 60)
			p[24] = byte(i)
			q.push(p, now.Add(time.Second/2), s)
		}
		// Expire only the old half of a wrapped ring.
		for i := 64; i < 96; i++ {
			if p := q.pop(now.Add(time.Second+1), s); p == nil || p[24] != byte(i) {
				t.Fatal("wrapped expiry lost fresh packet")
			}
		}
		if q.len() != 0 || len(q.free) != 1 || len(q.flows) != 0 {
			t.Fatal("flow storage was not reused")
		}
		for _, slot := range q.free[0].packets {
			if slot.data != nil {
				t.Fatal("ring retained packet payload")
			}
		}
	}
	if s.Snapshot().QueueExpired != 320 {
		t.Fatal("wrong expiry accounting", s.Snapshot())
	}
	// Distinct one-packet flows exercise bounded recycling and deficit reset.
	for i := 0; i < 1000; i++ {
		q.push(queuePacket(uint16(i), 60), now, s)
		if q.pop(now, s) == nil {
			t.Fatal("recycled flow stalled")
		}
	}
	if len(q.free) != 1 || q.free[0].deficit != 0 {
		t.Fatal("idle flow cache grew or kept credit")
	}
}

func TestVPNQueueBatchDoesNotRemovePacketThatCannotFit(t *testing.T) {
	q, s := newPacketQueue(0), &Stats{}
	now := time.Now()
	q.push(queuePacket(1000, 1500), now, s)
	q.push(queuePacket(1000, 1500), now, s)
	var storage [16][]byte
	if batch := q.popBatch(storage[:0], now, s, 1503, 3); len(batch) != 1 || q.len() != 1 {
		t.Fatal("wire budget lost a packet")
	}
	if batch := q.popBatch(storage[:0], now, s, 1502, 3); len(batch) != 0 || q.len() != 1 {
		t.Fatal("oversized head was dequeued")
	}
	if batch := q.popBatch(storage[:0], now, s, 1503, 3); len(batch) != 1 || q.len() != 0 {
		t.Fatal("budget blocked subsequent batch")
	}
}

func TestVPNQueueOverflowRecyclesEmptyFlowsWithinBound(t *testing.T) {
	q, stats, now := newPacketQueue(0), &Stats{}, time.Now()
	for i := 0; i < queueSize*10; i++ {
		q.push(queuePacket(uint16(i), 60), now, stats)
		if len(q.flows)+len(q.free) > queueSize || q.len() > queueSize {
			t.Fatal("flow cache exceeded packet bound")
		}
	}
	if stats.Snapshot().QueueOverflow != queueSize*9 {
		t.Fatal("wrong overflow count")
	}
	for i := 0; i < queueSize; i++ {
		if q.pop(now, stats) == nil {
			t.Fatal("overflow stranded a flow")
		}
	}
	if len(q.flows) != 0 || len(q.free) != queueSize || q.len() != 0 {
		t.Fatal("empty flows not recycled")
	}
}
