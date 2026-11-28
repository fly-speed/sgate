package vpn

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestQueuePoolKeepsInFlightAndLegacyPopOwnership(t *testing.T) {
	q, s, now := newPacketQueue(0), &Stats{}, time.Now()
	first := queuePacket(1000, 1280)
	first[24] = 41
	q.push(first, now, s)
	retained := q.pop(now, s)
	var storage [reliableBatchPackets][]byte
	for n := 0; n < 100; n++ {
		next := queuePacket(2000, 1280)
		next[24] = byte(n)
		q.pushBatch([][]byte{next, next, next}, now, s)
		batch := q.popBatch(storage[:0], now, s, reliableTLSBatchBytes, 3)
		for _, p := range batch {
			if !bytes.Equal(p, next) {
				t.Fatal("reused a live packet")
			}
		}
		q.releaseSentPackets(batch)
		clear(storage[:])
		if !bytes.Equal(retained, first) {
			t.Fatal("legacy pop ownership changed")
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	seen := map[*byte]bool{}
	for _, p := range q.spare {
		if seen[&p[0]] {
			t.Fatal("buffer returned twice")
		}
		seen[&p[0]] = true
	}
	if len(q.spare) > queueSpareLimit {
		t.Fatal("unbounded spare storage")
	}
}

func TestQueueBatchSpaceNotificationAdmitsPartialReliableBurst(t *testing.T) {
	q, s, now := newPacketQueue(0), &Stats{}, time.Now()
	packet := queuePacket(1000, 1280)
	for i := 0; i < queueSize; i++ {
		q.push(packet, now, s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	burst := make([][]byte, 16)
	for i := range burst {
		burst[i] = packet
	}
	go func() { done <- q.pushReliableBatch(ctx, ctx, burst, s) }()
	var storage [16][]byte
	for i := 0; i < 2; i++ {
		q.popBatch(storage[:0], now, s, reliableTLSBatchBytes, 3)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("batched notification stranded producer")
	}
	if q.len() > queueSize || s.Snapshot().QueueOverflow != 0 {
		t.Fatal("admission lost bounds or packets")
	}
}

func TestReliablePoolPreservesPolicyRejectedOwnershipTokens(t *testing.T) {
	server, cfg, _ := fixtureWire(t, 4, NoiseConfig{}, "tcp")
	local, _, _ := startClient(t, cfg)
	await(t, "authenticated peer", func() bool { return cfg.Stats.Snapshot().Active == 1 })
	policy := server.cfg.Live.Snapshot()
	policy.AllowPrivate = false
	server.cfg.Live.Update(policy)
	server.mu.Lock()
	p := server.peers[cfg.ClientIP]
	server.mu.Unlock()
	for n := 0; n < 64; n++ {
		rejected := ipPacket("192.168.99.1", cfg.ClientIP.String(), 60)
		a, b := ipPacket("8.8.8.8", cfg.ClientIP.String(), 60), ipPacket("8.8.8.8", cfg.ClientIP.String(), 60)
		a[24], b[24] = byte(n), byte(n+64)
		p.queue.pushBatch([][]byte{rejected, a, b}, time.Now(), server.cfg.Stats)
		receivePacket(t, local, a)
		receivePacket(t, local, b)
	}
	if server.cfg.Stats.Snapshot().Drops < 64 {
		t.Fatal("private source escaped send policy")
	}
}

func TestGenericQueueKeepsSmallPacketAllocationAndOwnership(t *testing.T) {
	q, s, now := newPacketQueue(0), &Stats{}, time.Now()
	p := queuePacket(1000, 60)
	for i := 0; i < queueSize+1; i++ {
		q.push(p, now, s)
	}
	got := q.pop(now, s)
	if cap(got) >= 1500 || q.pooled || len(q.spare) != 0 {
		t.Fatal("generic datagram queue opted into reliable pool")
	}
	p[24] = 17
	if bytes.Equal(got, p) {
		t.Fatal("generic queue aliases input")
	}
}

func TestReliablePoolCoversQueuedAndInFlightWorkingSet(t *testing.T) {
	q, s, now := newPacketQueue(0), &Stats{}, time.Now()
	q.enableReliablePool()
	p := queuePacket(1000, 60)
	var storage [reliableBatchPackets][]byte
	cycle := func() {
		for i := 0; i < queueSize; i++ {
			q.push(p, now, s)
		}
		held := q.popBatch(storage[:0], now, s, reliableTLSBatchBytes, 3)
		for i := 0; i < len(held); i++ {
			q.push(p, now, s)
		}
		q.releaseSentPackets(held)
		clear(storage[:])
		for q.len() > 0 {
			batch := q.popBatch(storage[:0], now, s, reliableTLSBatchBytes, 3)
			q.releaseSentPackets(batch)
			clear(storage[:])
		}
	}
	cycle()
	if len(q.spare) != queueSpareLimit {
		t.Fatal("in-flight buffers missing from bounded cache", len(q.spare))
	}
	if allocs := testing.AllocsPerRun(20, cycle); allocs != 0 {
		t.Fatal("steady working set still allocates", allocs)
	}
	if s.Snapshot().QueueOverflow != 0 {
		t.Fatal("pool changed admission limit")
	}
}
