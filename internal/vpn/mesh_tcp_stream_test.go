package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func meshTCPPacket(src, dst string, seq int) []byte {
	p := ipPacket(src, dst, 1280)
	p[9] = 6
	p[6], p[7] = 0, 0
	p[32] = 0x50
	p[33] = 0x18
	binary.BigEndian.PutUint32(p[24:28], uint32(seq))
	return p
}

func TestMeshTCPStreamBidirectionalAndDatagramIsolation(t *testing.T) {
	servers, _, devices := meshFixture(t, 2, false)
	for i, s := range servers {
		peer := servers[1-i].cfg.Mesh.ID
		s.mesh.mu.Lock()
		l := s.mesh.links[peer]
		s.mesh.mu.Unlock()
		if l == nil || l.meshTCP == nil || l.meshQUIC == nil || l.meshQUIC.snapshot().CongestionControl != "cubic" {
			t.Fatal("reliable TCP stream not negotiated")
		}
	}
	for i := 0; i < 128; i++ {
		for from := 0; from < 2; from++ {
			to := 1 - from
			p := meshTCPPacket(servers[from].cfg.gateway().String(), servers[to].cfg.gateway().String(), i)
			devices[from].out <- p
			receivePacket(t, devices[to], p)
		}
	}
	// Full-size UDP still uses datagram fragmentation, not the reliable TCP stream.
	p := ipPacket(servers[0].cfg.gateway().String(), servers[1].cfg.gateway().String(), 1280)
	devices[0].out <- p
	receivePacket(t, devices[1], p)
	for _, s := range servers {
		for _, n := range s.MeshNodes() {
			if n.Traffic != nil && (!n.Traffic.TCPStream || n.Traffic.TCPTX != 128*1280 || n.Traffic.TCPRX != 128*1280 || n.Traffic.TCPQueueDrops != 0) {
				t.Fatalf("wrong traffic counters: %+v", n.Traffic)
			}
		}
	}
}

func TestMeshTCPQueueIsBoundedAndDoesNotBlockRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &meshTCPStream{queue: newMeshTCPQueue()}
	l := &overlayLink{ctx: ctx, meshTCP: p, queue: make(chan *overlayPacket, meshTCPDatagramQueueSize), stats: &Stats{}}
	packet := meshTCPPacket("10.77.1.1", "10.77.2.1", 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < meshTCPQueueSize+8; i++ {
			l.send(packet)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("mesh TCP queue blocked shared reader")
	}
	if p.queue.count != meshTCPQueueSize || p.drops.Load() != 8 || l.stats.drops.Load() != 8 {
		t.Fatal("bounded queue/drop accounting failed")
	}
	// Pure TCP ACKs retain independent admission while the data queue is full.
	ack := bytes.Clone(packet[:40])
	binary.BigEndian.PutUint16(ack[2:4], 40)
	ack[33] = 0x10
	l.send(ack)
	if len(l.queue) != 1 || p.drops.Load() != 8 {
		t.Fatal("ACK stalled behind data")
	}
	p.drain()
	overlayPackets.Put(<-l.queue)
	if p.queue.count != 0 {
		t.Fatal("queue cleanup failed")
	}
	cancel()
	if l.send(packet) {
		t.Fatal("closed link accepted packet")
	}
}

func TestMeshTCPStreamLegacyHelloAndWindowIsolation(t *testing.T) {
	var h meshHello
	if err := json.Unmarshal([]byte(`{"id":"legacy","network":"10.77.0.0/16","mtu":1280}`), &h); err != nil || h.TCPStream {
		t.Fatal("legacy peer unexpectedly enabled new framing")
	}
	base, mesh := quicConfig(), meshQUICConfig()
	if base.CoalesceDatagrams || !mesh.CoalesceDatagrams || base.PacketReorderingThreshold != 0 || mesh.PacketReorderingThreshold != 20 || base.UseCubicCongestionControl || !mesh.UseCubicCongestionControl || base.MaxIncomingStreams != 1 || base.MaxStreamReceiveWindow != 8192 || mesh.MaxIncomingStreams != 2 || mesh.MaxStreamReceiveWindow < 8<<20 {
		t.Fatal("mesh window configuration leaked into client VPN")
	}
}

func TestMeshTCPStreamShortReadsAndInvalidRecords(t *testing.T) {
	for _, kind := range []string{"valid", "oversized", "truncated", "not-tcp"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			p := meshTCPPacket("10.77.1.1", "10.77.2.1", 123)
			if kind == "not-tcp" {
				p[9] = 17
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(p)))
			frame = append(frame, p...)
			if kind == "oversized" {
				binary.BigEndian.PutUint16(frame, 65535)
			}
			if kind == "truncated" {
				frame = frame[:17]
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer b.Close()
				for len(frame) > 0 {
					n := min(3, len(frame))
					if _, err := b.Write(frame[:n]); err != nil {
						return
					}
					frame = frame[n:]
				}
			}()
			delivered := 0
			stream := &meshTCPStream{stream: meshAuthTestStream{a}}
			err := stream.receive(func(batch [][]byte) {
				delivered += len(batch)
				for _, got := range batch {
					if !bytes.Equal(got[2:], p) {
						t.Error("reassembled packet corrupted")
					}
				}
			})
			a.Close()
			<-done
			if kind == "valid" {
				if err != io.EOF || delivered != 1 {
					t.Fatalf("valid record: %v, %d", err, delivered)
				}
			} else if err == nil || delivered != 0 {
				t.Fatalf("invalid record accepted: %v, %d", err, delivered)
			}
		})
	}
}

func TestMeshTCPReceiveBurstRespectsDeviceBatchLimit(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var frames []byte
	const count = 80
	for i := 0; i < count; i++ {
		packet := meshTCPPacket("10.77.1.1", "10.77.2.1", i)
		frames = binary.BigEndian.AppendUint16(frames, uint16(len(packet)))
		frames = append(frames, packet...)
	}
	done := make(chan error, 1)
	go func() { defer b.Close(); done <- writeAll(b, frames) }()
	delivered := 0
	stream := &meshTCPStream{stream: meshAuthTestStream{a}}
	err := stream.receive(func(batch [][]byte) {
		if len(batch) > reliableBatchPackets {
			t.Errorf("%d packets exceed device batch limit %d", len(batch), reliableBatchPackets)
		}
		for _, p := range batch {
			if got := binary.BigEndian.Uint32(p[26:30]); got != uint32(delivered) {
				t.Errorf("out-of-order sequence %d at %d", got, delivered)
			}
			delivered++
		}
	})
	if err != io.EOF || delivered != count {
		t.Fatalf("burst lost: %d/%d, %v", delivered, count, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestMeshWriteBatch(t *testing.T) {
	for _, tc := range []struct{ limit, n, ms, want int }{
		{24, 24, 80, 12}, {12, 12, 35, 6}, {6, 6, 45, 6}, {6, 6, 17, 6}, {6, 6, 4, 12}, {12, 10, 1, 24}, {24, 24, 1, 24},
	} {
		if got := meshWriteBatch(tc.limit, tc.n, time.Duration(tc.ms)*time.Millisecond); got != tc.want {
			t.Fatalf("%+v got %d", tc, got)
		}
	}
}
