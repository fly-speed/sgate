package vpn

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// These microbenchmarks isolate scheduler and record framing costs. They do not
// measure TUN syscalls, encryption, or throughput on a real VPN network.
func BenchmarkVPNQueue(b *testing.B) {
	for _, burst := range []int{1, 64} {
		b.Run(fmt.Sprintf("burst%d", burst), func(b *testing.B) {
			q, stats := newPacketQueue(0), &Stats{}
			p, now := queuePacket(1000, 1280), time.Now()
			// Warm reusable scheduler storage before measuring steady state.
			for j := 0; j < burst; j++ {
				q.push(p, now, stats)
			}
			for j := 0; j < burst; j++ {
				q.pop(now, stats)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(p) * burst))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := 0; j < burst; j++ {
					q.push(p, now, stats)
				}
				for j := 0; j < burst; j++ {
					q.pop(now, stats)
				}
			}
		})
	}
}

type discardRecordConn struct{ net.Conn }

func (discardRecordConn) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkVPNRecordWrite(b *testing.B) {
	c := &recordConnection{raw: discardRecordConn{}, ctx: context.Background()}
	p := make([]byte, 1280)
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.sendIP(p); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVPNRecordBatch(b *testing.B) {
	packets := make([][]byte, 6)
	for i := range packets {
		packets[i] = make([]byte, 1280)
	}
	c := &recordConnection{raw: discardRecordConn{}, ctx: context.Background()}
	if err := c.sendIPs(packets); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(6 * 1280)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.sendIPs(packets); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVPNQueueBatch(b *testing.B) {
	q, s, now := newPacketQueue(0), &Stats{}, time.Now()
	p := queuePacket(1000, 1280)
	var storage [16][]byte
	for j := 0; j < queueSize; j++ {
		q.push(p, now, s)
	}
	for q.len() > 0 {
		q.popBatch(storage[:0], now, s, reliableBatchBytes, 3)
	}
	b.ReportAllocs()
	b.SetBytes(queueSize * 1280)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < queueSize; j++ {
			q.push(p, now, s)
		}
		left := queueSize
		for left > 0 {
			left -= len(q.popBatch(storage[:0], now, s, reliableBatchBytes, 3))
		}
	}
}

func BenchmarkVPNWSSBatch(b *testing.B) {
	for _, direction := range []string{"client-send", "server-send"} {
		b.Run(direction, func(b *testing.B) {
			for _, batch := range []bool{false, true} {
				b.Run(fmt.Sprintf("batch%t", batch), func(b *testing.B) {
					writer, reader := testWSSPair(b)
					if direction == "server-send" {
						writer, reader = reader, writer
					}
					c := &recordConnection{raw: writer, ctx: context.Background()}
					packets := make([][]byte, 6)
					for i := range packets {
						packets[i] = queuePacket(1000, 1280)
					}
					done := make(chan error, 1)
					go func() {
						// Reuse the legacy reader's payload buffer here so benchmark allocations
						// reflect framing/TLS rather than test-side per-packet allocations.
						var header [3]byte
						var payload [1500]byte
						for i := 0; i < b.N*6; i++ {
							if _, err := io.ReadFull(reader, header[:]); err != nil {
								done <- err
								return
							}
							n := int(binary.BigEndian.Uint16(header[1:]))
							if header[0] != recordIP || n != 1280 {
								done <- fmt.Errorf("invalid record %v", header)
								return
							}
							if _, err := io.ReadFull(reader, payload[:n]); err != nil {
								done <- err
								return
							}
						}
						done <- nil
					}()
					b.ReportAllocs()
					b.SetBytes(6 * 1280)
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if batch {
							if err := c.sendIPs(packets); err != nil {
								b.Fatal(err)
							}
						} else {
							for _, p := range packets {
								if err := c.sendIP(p); err != nil {
									b.Fatal(err)
								}
							}
						}
					}
					if err := <-done; err != nil {
						b.Fatal(err)
					}
				})
			}
		})
	}
}

func BenchmarkVPNRecordReceive(b *testing.B) {
	a, raw := net.Pipe()
	receiver := newRecordConnection(a)
	b.Cleanup(func() { raw.Close(); receiver.CloseWithError(0, "done") })
	p := queuePacket(1000, 1280)
	wire := append([]byte{recordIP, 5, 0}, p...)
	done := make(chan error, 1)
	b.ReportAllocs()
	b.SetBytes(1280)
	b.ResetTimer()
	go func() {
		for i := 0; i < b.N; i++ {
			if _, err := raw.Write(wire); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < b.N; i++ {
		packet, err := receiver.ReceiveDatagram(context.Background())
		if err != nil || len(packet) != 1282 {
			b.Fatal("receive failed", err)
		}
	}
	if err := <-done; err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
}

func BenchmarkVPNQueueManyFlows(b *testing.B) {
	q, stats, now := newPacketQueue(0), &Stats{}, time.Now()
	var packets [queueSize][]byte
	for i := range packets {
		packets[i] = queuePacket(uint16(1000+i), 1280)
	}
	for _, p := range packets {
		q.push(p, now, stats)
	}
	for range packets {
		q.pop(now, stats)
	}
	b.ReportAllocs()
	b.SetBytes(queueSize * 1280)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, p := range packets {
			q.push(p, now, stats)
		}
		for range packets {
			q.pop(now, stats)
		}
	}
}
