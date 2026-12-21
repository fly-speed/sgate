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
	for _, mode := range []string{"cubic", "bbr"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("SGATE_MESH_QUIC_CC", mode)
			testMeshStreamCC(t, mode)
		})
	}
}

func testMeshStreamCC(t *testing.T, mode string) {
	servers, _, devices := meshFixture(t, 2, false)
	for i, s := range servers {
		peer := servers[1-i].cfg.Mesh.ID
		s.mesh.mu.Lock()
		l := s.mesh.links[peer]
		s.mesh.mu.Unlock()
		if l == nil || l.meshTCP == nil || l.meshQUIC == nil || l.meshQUIC.snapshot().CongestionControl != mode {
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
			if n.Traffic != nil && (!n.Traffic.TCPStream || n.Traffic.TCPLanes != meshLaneCount || n.Traffic.TCPTX != 128*1280 || n.Traffic.TCPRX != 128*1280 || n.Traffic.TCPQueueDrops != 0) {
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
	t.Setenv("SGATE_MESH_QUIC_CC", "")
	var h meshHello
	if err := json.Unmarshal([]byte(`{"id":"legacy","network":"10.77.0.0/16","mtu":1280}`), &h); err != nil || h.TCPStream {
		t.Fatal("legacy peer unexpectedly enabled new framing")
	}
	base, mesh := quicConfig(), meshQUICConfig()
	if base.CoalesceDatagrams || !mesh.CoalesceDatagrams || base.PacketReorderingThreshold != 0 || mesh.PacketReorderingThreshold != 20 || base.UseCubicCongestionControl || !mesh.UseCubicCongestionControl || base.MaxIncomingStreams != 1 || base.MaxStreamReceiveWindow != 8192 || mesh.MaxIncomingStreams != 3+meshLaneCount || mesh.MaxStreamReceiveWindow < 8<<20 {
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
			if cap(p) != len(p) || p[0] != 2 || p[1] != 0 {
				t.Fatal("record header or slice boundary incorrect")
			}
			if got := binary.BigEndian.Uint32(p[26:30]); got != uint32(delivered) {
				t.Errorf("out-of-order sequence %d at %d", got, delivered)
			}
			delivered++
		}
	})
	if stream.rx.Load() != count*1280 {
		t.Fatalf("unexpected TCP payload byte count: %d", stream.rx.Load())
	}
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

func TestMeshTCPLaneIsolation(t *testing.T) {
	m := &meshLanes{pins: make(map[meshFlowKey]meshPin)}
	for i := range m.streams {
		m.streams[i] = &meshTCPStream{lanes: m, queue: newMeshTCPQueue()}
		m.streams[i].queue.shared = &m.queued
	}
	root := m.streams[0]
	syn := func(port uint16) []byte {
		b := meshTCPPacket("10.77.1.1", "10.77.4.1", 1)[:40]
		binary.BigEndian.PutUint16(b[20:], 8000)
		binary.BigEndian.PutUint16(b[22:], port)
		b[33] = 0x12
		return b
	}
	for port := uint16(1); port <= 2; port++ {
		b := syn(port)
		lane := root.selectLane(b, false)
		if lane != m.streams[port-1] {
			t.Fatal("simultaneous downloads share a stream")
		}
		b = b[:1280]
		b[33] = 0x18
		if root.selectLane(b, false) != lane || root.selectLane(b[:50], false) != lane {
			t.Fatal("changed lane on packet size")
		}
		ack := meshTCPPacket("10.77.4.1", "10.77.1.1", 1)[:40]
		binary.BigEndian.PutUint16(ack[20:], port)
		binary.BigEndian.PutUint16(ack[22:], 8000)
		ack[33] = 0x10
		if root.selectLane(ack, true) != lane {
			t.Fatal("reverse ACK misses download window")
		}
	}
	for i := 3; i < 100; i++ {
		l := root.selectLane(syn(uint16(i)), false)
		if l == root || l == m.streams[1] {
			t.Fatal("short connection blocked behind download")
		}
	}
	legacy := &meshTCPStream{}
	if legacy.selectLane(syn(1), false) != legacy || len(legacy.streams()) != 1 {
		t.Fatal("legacy routing")
	}
	m.queued.Store(meshTCPQueueSize + meshTCPReserve)
	p := &overlayPacket{n: 40}
	copy(p.data[:], syn(100))
	if m.streams[2].queue.push(p) != 0 || m.queued.Load() != meshTCPQueueSize+meshTCPReserve {
		t.Fatal("per-link bound exceeded")
	}
	m.queued.Store(0)
	if m.streams[2].queue.push(p) != 1 {
		t.Fatal("admission")
	}
	var out [1]*overlayPacket
	if m.streams[2].queue.pop(out[:]) != 1 || m.queued.Load() != 0 {
		t.Fatal("queue accounting")
	}
}

// Hold one reliable record in the middle of its write. Another connection
// must be able to deliver a complete SYN-ACK without unblocking that writer.
func TestMeshTCPBlockedBulkWriter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &overlayLink{ctx: ctx, stats: &Stats{}}
	m := &meshLanes{pins: make(map[meshFlowKey]meshPin)}
	var readers [meshLaneCount]net.Conn
	stopped := make(chan struct{}, meshLaneCount)
	for i := range readers {
		a, b := net.Pipe()
		readers[i] = b
		b.SetReadDeadline(time.Now().Add(3 * time.Second))
		lane := &meshTCPStream{lanes: m, queue: newMeshTCPQueue(), stream: meshAuthTestStream{a}}
		m.streams[i] = lane
		defer a.Close()
	}
	l.meshTCP = m.streams[0]
	for _, lane := range m.streams {
		go func() { defer func() { stopped <- struct{}{} }(); _ = lane.send(l, 1280) }()
	}
	defer func() {
		cancel()
		for _, r := range readers {
			r.Close()
		}
		for _, lane := range m.streams {
			<-stopped
			lane.drain()
		}
	}()
	packet := meshTCPPacket("10.77.1.1", "10.77.4.1", 1)
	binary.BigEndian.PutUint16(packet[22:], 1234)
	packet[33] = 0x12
	send := func(n int) {
		b := overlayPackets.Get().(*overlayPacket)
		b.n = n
		b.transit = false
		copy(b.data[:], packet[:n])
		l.meshTCP.enqueue(l, b)
	}
	send(1280)
	var header [2]byte
	if _, err := io.ReadFull(readers[0], header[:]); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(packet[22:], 1235)
	binary.BigEndian.PutUint16(packet[2:], 40)
	send(40)
	var buf [42]byte
	if _, err := io.ReadFull(readers[1], buf[:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[2:], packet[:40]) {
		t.Fatal("short packet corrupted")
	}
}

func TestMeshTUNBatch(t *testing.T) {
	a := meshTCPPacket("10.77.1.1", "10.77.2.1", 1)
	b := bytes.Clone(a)
	b[27]++
	batch := [][]byte{a, b}
	k, ok := meshTUNKey(batch, 1280)
	if !ok || k != meshTCPKey(a) {
		t.Fatal("expected common four-tuple")
	}
	for _, pos := range []int{0, 2, 6, 9, 12, 16, 21, 23, 33} {
		b[pos] ^= 1
		if _, ok := meshTUNKey(batch, 1280); ok {
			t.Fatalf("accepted change at %d", pos)
		}
		b[pos] ^= 1
	}
	l := &overlayLink{stats: &Stats{}}
	q := newMeshTCPQueue()
	p := &meshTCPStream{queue: q}
	p.enqueueBatch(l, batch, k)
	var out [2]*overlayPacket
	if q.pop(out[:]) != 2 || p.peak.Load() != 2 {
		t.Fatal("incorrect admission")
	}
	for i, v := range out {
		if v.transit || !bytes.Equal(v.data[:v.n], batch[i]) {
			t.Fatal("packet or order changed")
		}
		overlayPackets.Put(v)
	}
}

func TestMeshTUNBatchAdmission(t *testing.T) {
	l := &overlayLink{stats: &Stats{}}
	q := newMeshTCPQueue()
	p := &meshTCPStream{queue: q}
	lanes := new(meshLanes)
	q.shared = &lanes.queued
	q.shared.Store(meshTCPQueueSize - 1)
	a := meshTCPPacket("10.77.1.1", "10.77.2.1", 1)
	want := bytes.Clone(a)
	batch := [][]byte{a, a, a}
	p.enqueueBatch(l, batch, meshTCPKey(a))
	clear(a)
	var out [3]*overlayPacket
	if q.pop(out[:]) != 1 || !bytes.Equal(out[0].data[:out[0].n], want) ||
		p.drops.Load() != 2 || l.stats.drops.Load() != 2 || q.shared.Load() != meshTCPQueueSize-1 {
		t.Fatal("shared admission, packet ownership or drop count changed")
	}
	overlayPackets.Put(out[0])
}

func BenchmarkMeshTUNEnqueue(b *testing.B) {
	for _, mode := range []string{"single", "batch"} {
		b.Run(mode, func(b *testing.B) {
			s := &meshTCPStream{queue: newMeshTCPQueue()}
			lanes := &meshLanes{pins: make(map[meshFlowKey]meshPin)}
			s.lanes = lanes
			lanes.streams[0] = s
			l := &overlayLink{ctx: context.Background(), stats: &Stats{}, meshTCP: s}
			a := meshTCPPacket("10.77.1.1", "10.77.2.1", 1)
			packets := [][]byte{a, a, a, a, a, a, a, a}
			var out [8]*overlayPacket
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if mode == "batch" {
					key, ok := meshTUNKey(packets, 1280)
					if !ok {
						b.Fatal("invalid batch")
					}
					s.enqueueBatch(l, packets, key)
				} else {
					for _, v := range packets {
						l.send(v)
					}
				}
				if s.queue.pop(out[:]) != len(out) {
					b.Fatal("packet count")
				}
				for _, v := range out {
					overlayPackets.Put(v)
				}
			}
		})
	}
}

func TestMeshTUNBatchActiveTail(t *testing.T) {
	q := newMeshTCPQueue()
	lanes := new(meshLanes)
	q.shared = &lanes.queued
	p := &meshTCPStream{queue: q}
	l := &overlayLink{stats: &Stats{}}
	a := meshTCPPacket("10.77.1.1", "10.77.2.1", 1)
	k := meshTCPKey(a)
	q.shared.Store(meshTCPQueueSize - 5)
	for i := range 3 {
		a[27] = byte(i)
		p.enqueueBatch(l, [][]byte{a, a}, k)
	}
	clear(a)
	if q.count != 5 || q.shared.Load() != meshTCPQueueSize || p.drops.Load() != 1 || p.peak.Load() != meshTCPQueueSize {
		t.Fatal("bad batch accounting")
	}
	var out [6]*overlayPacket
	if q.pop(out[:]) != 5 || q.shared.Load() != meshTCPQueueSize-5 {
		t.Fatal("queue leak")
	}
	for i, v := range out[:5] {
		if v.data[27] != byte(i/2) || v.transit || v.next != nil {
			t.Fatal("order or ownership")
		}
		overlayPackets.Put(v)
	}
}

func TestMeshBulkWriteRecoversAfterSlowWrite(t *testing.T) {
	for _, tc := range []struct {
		bulk     bool
		ms, want int
	}{{true, 8, 12}, {false, 8, 6}, {true, 13, 6}, {true, 31, 6}} {
		if got := meshNextWriteBatch(6, 6, time.Duration(tc.ms)*time.Millisecond, tc.bulk); got != tc.want {
			t.Fatalf("%+v got %d", tc, got)
		}
	}
}
