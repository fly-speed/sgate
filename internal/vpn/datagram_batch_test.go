package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPReceiveBatchBoundOrderAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &udpConnection{ctx: ctx, packets: make(chan []byte, 64)}
	for i := 0; i < 40; i++ {
		c.packets <- []byte{byte(i)}
	}
	storage := make([][]byte, 0, 64)
	for offset := 0; offset < 40; {
		batch, err := c.receiveDatagrams(ctx, storage)
		if err != nil || len(batch) != min(16, 40-offset) {
			t.Fatalf("batch %d: %d %v", offset, len(batch), err)
		}
		for i, p := range batch {
			if len(p) != 1 || p[0] != byte(offset+i) {
				t.Fatal("lost or reordered datagram")
			}
		}
		offset += len(batch)
	}
	// A quiet connection must return a queued packet immediately, without waiting
	// to fill the batch; an empty connection must unblock on close/cancellation.
	c.packets <- []byte{99}
	done := make(chan error, 1)
	go func() {
		batch, err := c.receiveDatagrams(ctx, storage)
		if err == nil && (len(batch) != 1 || batch[0][0] != 99) {
			err = errors.New("quiet packet lost")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("batch waited for more packets")
	}
	go func() { _, err := c.receiveDatagrams(context.Background(), storage); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not unblock receive")
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	c.packets <- []byte{1}
	if _, err := c.receiveDatagrams(cancelled, storage); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(c.packets) != 1 {
		t.Fatal("cancelled receiver consumed data")
	}
	if _, err := c.receiveDatagrams(context.Background(), nil); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
}

func TestBorrowedReassemblyOwnershipAndValidation(t *testing.T) {
	now := time.Now()
	var r reassembler
	packet := ipPacket("10.77.0.2", "8.8.8.8", 1000)
	var frame []byte
	if err := fragments(packet, 1, func(p []byte) error { frame = p; return nil }); err != nil {
		t.Fatal(err)
	}
	owned, err := r.push(frame, 1280, now)
	if err != nil {
		t.Fatal(err)
	}
	borrowed, err := r.pushBorrowed(frame, 1280, now)
	if err != nil || !bytes.Equal(borrowed, packet) {
		t.Fatal(err)
	}
	if cap(borrowed) != len(borrowed) {
		t.Fatal("borrow can overwrite adjacent datagram")
	}
	frame[headerSize+20] ^= 255
	if borrowed[20] == owned[20] || !bytes.Equal(owned, packet) {
		t.Fatal("ownership contract changed")
	}
	for _, bad := range [][]byte{nil, frame[:len(frame)-1], append(append([]byte(nil), frame...), 0)} {
		if _, err := r.pushBorrowed(bad, 1280, now); err == nil {
			t.Fatal("malformed frame accepted")
		}
	}
	// Incomplete fragments must survive reuse of the input datagram buffer.
	packet = ipPacket("10.77.0.2", "8.8.8.8", 1280)
	var parts [][]byte
	fragments(packet, 2, func(p []byte) error { parts = append(parts, p); return nil })
	if p, err := r.pushBorrowed(parts[1], 1280, now); err != nil || p != nil {
		t.Fatal(err)
	}
	clear(parts[1])
	got, err := r.pushBorrowed(parts[0], 1280, now)
	if err != nil || !bytes.Equal(got, packet) {
		t.Fatal("retained fragment was overwritten", err)
	}
}

func BenchmarkDatagramSingleFragmentReceive(b *testing.B) {
	packet := ipPacket("10.77.0.2", "8.8.8.8", 1000)
	var frame []byte
	fragments(packet, 1, func(p []byte) error { frame = p; return nil })
	now := time.Now()
	for _, borrow := range []bool{false, true} {
		name := "owned"
		if borrow {
			name = "borrowed"
		}
		b.Run(name, func(b *testing.B) {
			var r reassembler
			b.ReportAllocs()
			b.SetBytes(int64(len(packet)))
			for i := 0; i < b.N; i++ {
				p, err := r.pushPacket(frame, 1280, now, borrow)
				if err != nil || len(p) != len(packet) {
					b.Fatal(err)
				}
			}
		})
	}
}

type udpFrameCapture struct{ captureRecordConn }

func (*udpFrameCapture) SetWriteDeadline(time.Time) error { return nil }

func TestUDPReusableFramePreservesLegacyWireAndShortWrite(t *testing.T) {
	raw := &udpFrameCapture{}
	c := &udpConnection{raw: raw, ctx: context.Background(), stats: &Stats{}}
	var want []byte
	for _, kind := range []byte{udpPacket, udpControl, udpKeepalive, udpControlACK, udpPacket} {
		var payload []byte
		switch kind {
		case udpPacket:
			payload = bytes.Repeat([]byte{kind}, 1014)
		case udpControl:
			payload = []byte("control")
		case udpControlACK:
			payload = []byte{0, 0, 0, 1}
		}
		encoded, err := encodeUDPFrame(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, encoded...)
		if err := c.write(kind, payload); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(raw.data.Bytes(), want) {
		t.Fatal("reusable frame changed legacy wire")
	}
	raw.maxWrite = 3
	before := raw.writes
	if err := c.SendDatagram([]byte("partial")); !errors.Is(err, io.ErrShortWrite) || raw.writes != before+1 {
		t.Fatal("short datagram was replayed", err)
	}
}

func TestUDPReusableFragmentsMatchLegacyAndSurviveReassembly(t *testing.T) {
	workspace := make([]byte, headerSize+fragmentPayload)
	for _, size := range []int{20, 1000, 1001, 1280, 1500} {
		packet := ipPacket("10.77.0.2", "8.8.8.8", size)
		var want, got [][]byte
		fragments(packet, 123, func(p []byte) error { want = append(want, p); return nil })
		err := fragmentsBuffer(packet, 123, func(p []byte) error { got = append(got, bytes.Clone(p)); return nil }, workspace)
		if err != nil || len(want) != len(got) {
			t.Fatal(err)
		}
		var r reassembler
		var received []byte
		for i, p := range got {
			if !bytes.Equal(p, want[i]) {
				t.Fatal("fragment wire changed")
			}
			received, err = r.pushBorrowed(p, 1500, time.Now())
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(received, packet) {
			t.Fatal("fragment buffer reuse corrupted packet")
		}
	}
}

type udpIdleCapture struct {
	net.Conn
	deadlines atomic.Int32
}

func (c *udpIdleCapture) SetReadDeadline(deadline time.Time) error {
	c.deadlines.Add(1)
	return c.Conn.SetReadDeadline(deadline)
}

func TestUDPIdleReaderRefreshesWithoutPerPacketTimers(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conn := &udpIdleCapture{Conn: a}
	reader := udpIdleReader{conn: conn, idle: 200 * time.Millisecond}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 12; i++ {
			time.Sleep(30 * time.Millisecond)
			if _, err := b.Write([]byte{byte(i)}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	var p [1]byte
	for i := 0; i < 12; i++ {
		n, err := reader.Read(p[:])
		if err != nil || n != 1 || p[0] != byte(i) {
			t.Fatal("active connection expired or reordered", i, n, err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := conn.deadlines.Load(); n >= 12 {
		t.Fatal("reset deadline for every packet", n)
	}
	began := time.Now()
	_, err := reader.Read(p[:])
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal("idle connection did not time out", err)
	}
	if elapsed := time.Since(began); elapsed < 150*time.Millisecond || elapsed > time.Second {
		t.Fatal("idle deadline no longer follows last traffic", elapsed)
	}
}

type gsoBurstMemoryDevice struct {
	*memoryDevice
	gate chan struct{}
}

func (d *gsoBurstMemoryDevice) ReadPackets(buffers [][]byte) (int, error) {
	select {
	case <-d.gate:
	case <-d.closed:
		return 0, io.EOF
	}
	n, err := d.memoryDevice.Read(buffers[0])
	if err != nil {
		return 0, err
	}
	buffers[0] = buffers[0][:n]
	count := 1
	for count < len(buffers) {
		select {
		case p := <-d.out:
			n = copy(buffers[count], p)
			buffers[count] = buffers[count][:n]
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}
func TestUDPSinglePGSOBurstHandsOffWithoutBlockingIngress(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	_, cfg, remote := fixtureWire(t, 2, NoiseConfig{}, "udp")
	local := &gsoBurstMemoryDevice{memoryDevice: newMemoryDevice(), gate: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunClient(ctx, cfg, local) }()
	t.Cleanup(func() {
		cancel()
		local.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("client did not stop")
		}
	})
	await(t, "UDP connection active", func() bool { return cfg.Stats.Snapshot().Active == 1 })
	const count = 128
	packets := make([][]byte, count)
	for i := range packets {
		p := ipPacket("10.77.0.2", "10.77.0.1", 1000)
		// ipPacket randomizes the fragment bits. A segmentation burst
		// belongs to one flow, never a mix of fragment and UDP queues.
		p[6], p[7], p[10], p[11] = 0, 0, 0, 0
		binary.BigEndian.PutUint16(p[10:12], testChecksum(p[:20]))
		copy(p[20:24], []byte{0, 80, 0x4e, 0x20})
		binary.BigEndian.PutUint16(p[24:26], uint16(len(p)-20))
		p[26], p[27] = 0, 0
		binary.BigEndian.PutUint32(p[40:44], uint32(i))
		packets[i] = p
	}
	// Present a whole segmentation burst before any device read can consume it.
	for _, p := range packets {
		local.out <- p
	}
	close(local.gate)
	for _, p := range packets {
		receivePacket(t, remote, p)
	}
	stats := cfg.Stats.Snapshot()
	if stats.QueueOverflow != 0 || stats.QueuePeak > queueSize {
		t.Fatal("GSO handoff lost packets or exceeded queue bound", stats)
	}
}
