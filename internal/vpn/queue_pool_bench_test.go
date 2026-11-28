package vpn

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"
)

func BenchmarkVPNReliableQueueCycle(b *testing.B) {
	q, s := newPacketQueue(0), &Stats{}
	ctx := context.Background()
	release := func([][]byte) {}
	if pool, ok := any(q).(interface{ releaseSentPackets([][]byte) }); ok {
		release = pool.releaseSentPackets
	}
	var packets [16][]byte
	for i := range packets {
		packets[i] = queuePacket(1000, 1280)
	}
	var storage [16][]byte
	cycle := func() {
		if err := q.pushReliableBatch(ctx, ctx, packets[:], s); err != nil {
			b.Fatal(err)
		}
		for q.len() > 0 {
			batch := q.popBatch(storage[:0], time.Now(), s, reliableTLSBatchBytes, 3)
			release(batch)
			clear(storage[:])
		}
	}
	cycle()
	b.ReportAllocs()
	b.SetBytes(16 * 1280)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cycle()
	}
}

func BenchmarkVPNReliableQueueConcurrent(b *testing.B) {
	for _, procs := range []int{1, 2} {
		b.Run(fmt.Sprint(procs), func(b *testing.B) {
			previous := runtime.GOMAXPROCS(procs)
			defer runtime.GOMAXPROCS(previous)
			q, s := newPacketQueue(0), &Stats{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			release := func([][]byte) {}
			if pool, ok := any(q).(interface{ releaseSentPackets([][]byte) }); ok {
				release = pool.releaseSentPackets
			}
			var packets [16][]byte
			for i := range packets {
				packets[i] = queuePacket(1000, 1280)
			}
			c := &recordConnection{raw: discardRecordConn{}, ctx: ctx, writeBatchBytes: reliableTLSBatchBytes}
			var storage [16][]byte
			if err := q.pushReliableBatch(ctx, ctx, packets[:], s); err != nil {
				b.Fatal(err)
			}
			for q.len() > 0 {
				batch := q.popBatch(storage[:0], time.Now(), s, reliableTLSBatchBytes, 3)
				release(batch)
			}
			clear(storage[:])
			done := make(chan error, 1)
			b.ReportAllocs()
			b.SetBytes(16 * 1280)
			b.ResetTimer()
			go func() {
				for i := 0; i < b.N; i++ {
					if err := q.pushReliableBatch(ctx, ctx, packets[:], s); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			count, writes := 0, 0
			for count < b.N*16 {
				batch := q.popBatch(storage[:0], time.Now(), s, reliableTLSBatchBytes, 3)
				if len(batch) == 0 {
					<-q.ready
					continue
				}
				if err := c.sendIPs(batch); err != nil {
					b.Fatal(err)
				}
				count += len(batch)
				writes++
				release(batch)
				clear(storage[:])
			}
			if err := <-done; err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			b.ReportMetric(float64(count)/float64(writes), "packets/write")
		})
	}
}
