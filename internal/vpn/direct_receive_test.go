package vpn

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestServerDirectReceiveReusesBorrowedBuffersAndPreservesRecords(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer c.CloseWithError(0, "done")
	defer b.Close()
	delivered := make(chan []byte, 64)
	pointers := make(chan *byte, 64)
	c.packetHandler <- func(batch [][]byte) error {
		for _, p := range batch {
			delivered <- append([]byte(nil), p...)
			pointers <- &p[2]
		}
		return nil
	}
	want := make([][]byte, 40)
	go func() {
		for i := range want {
			packet := queuePacket(uint16(1000+i), 1280)
			wire := appendRecord(nil, recordIP, packet)
			if _, err := b.Write(wire); err != nil {
				return
			}
		}
	}()
	var first *byte
	for i := range want {
		select {
		case got := <-delivered:
			expected := queuePacket(uint16(1000+i), 1280)
			if !bytes.Equal(got[2:], expected) {
				t.Fatal("changed or reordered IP record", i)
			}
			ptr := <-pointers
			if first == nil {
				first = ptr
			} else if ptr != first {
				t.Fatal("workspace not reused after synchronous callback")
			}
		case <-time.After(time.Second):
			t.Fatal("direct delivery stalled")
		}
	}
	// Legacy recordPacket data is also forwarded unchanged to the decoder.
	fragment := []byte{1, 0, 7, 8, 9}
	go func() { b.Write(appendRecord(nil, recordPacket, fragment)) }()
	select {
	case got := <-delivered:
		if !bytes.Equal(got, fragment) {
			t.Fatal("legacy fragment changed")
		}
	case <-time.After(time.Second):
		t.Fatal("legacy fragment stalled")
	}
}

func TestServerDirectReceiveClosesWhileAwaitingAuthenticatedHandler(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer b.Close()
	go func() { b.Write(appendRecord(nil, recordIP, queuePacket(1000, 60))) }()
	done := make(chan struct{})
	go func() { c.CloseWithError(0, "cancel unauthenticated peer"); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown blocked waiting for packet handler")
	}
}

func TestServerDirectReceivePropagatesDeliveryFailure(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer b.Close()
	defer c.CloseWithError(0, "done")
	c.packetHandler <- func([][]byte) error { return io.ErrClosedPipe }
	go func() { b.Write(appendRecord(nil, recordIP, queuePacket(1000, 60))) }()
	select {
	case <-c.Context().Done():
		if c.failure() != io.ErrClosedPipe {
			t.Fatal(c.failure())
		}
	case <-time.After(time.Second):
		t.Fatal("delivery failure did not close connection")
	}
}

func BenchmarkVPNRecordDirectReceive(b *testing.B) {
	a, raw := net.Pipe()
	receiver := newServerRecordConnection(a)
	b.Cleanup(func() { raw.Close(); receiver.CloseWithError(0, "done") })
	received := make(chan struct{})
	receiver.packetHandler <- func(batch [][]byte) error {
		for _, p := range batch {
			if len(p) != 1282 {
				return io.ErrUnexpectedEOF
			}
		}
		received <- struct{}{}
		return nil
	}
	p := queuePacket(1000, 1280)
	wire := appendRecord(nil, recordIP, p)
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
		select {
		case <-received:
		case <-receiver.Context().Done():
			b.Fatal(receiver.failure())
		}
	}
	if err := <-done; err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
}

func TestServerCloseUnblocksDirectDeviceWrite(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer b.Close()
	dev := newMemoryDevice()
	// Saturate the device so delivery cannot finish until Close releases it.
	for i := 0; i < cap(dev.in); i++ {
		dev.in <- []byte{1}
	}
	entered := make(chan struct{})
	c.packetHandler <- func(packets [][]byte) error { close(entered); _, err := dev.Write(packets[0][2:]); return err }
	s := &Server{dev: dev, closed: make(chan struct{})}
	s.reliableConns.Store(c, true)
	go func() { b.Write(appendRecord(nil, recordIP, queuePacket(1000, 60))) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("device write not reached")
	}
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		dev.Close()
		t.Fatal("server waited for device write before closing device")
	}
}

func TestServerCloseUnblocksMeshDeviceWrite(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer b.Close()
	dev := newMemoryDevice()
	// Saturate the device so delivery cannot finish until Close releases it.
	for i := 0; i < cap(dev.in); i++ {
		dev.in <- []byte{1}
	}
	entered := make(chan struct{})
	c.packetHandler <- func(packets [][]byte) error { close(entered); _, err := dev.Write(packets[0][2:]); return err }
	s := &Server{dev: dev, closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.mesh = &meshNetwork{listener: &meshListener{ctx: ctx, cancel: cancel}, links: map[string]*overlayLink{"peer": newOverlayTransportLink(c, st, &Stats{})}}
	go func() { b.Write(appendRecord(nil, recordIP, queuePacket(1000, 60))) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("device write not reached")
	}
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		dev.Close()
		t.Fatal("server waited for device write before closing device")
	}
}

func TestServerBorrowedRecordsSurviveBufferRefillsAndAppend(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer c.CloseWithError(0, "done")
	defer b.Close()
	const count = 15
	received := make(chan []byte, count)
	borrowed := 0
	c.packetHandler <- func(batch [][]byte) error {
		for _, record := range batch {
			if len(record) != 1282 || record[0] != 2 || record[1] != 0 {
				return io.ErrUnexpectedEOF
			}
			if cap(record) == len(record) {
				borrowed++
				extended := append(record, 0xaa)
				extended[len(record)] = 0xbb
			}
			received <- append([]byte(nil), record[2:]...)
		}
		return nil
	}
	var wire []byte
	for i := 0; i < count; i++ {
		wire = appendRecord(wire, recordIP, queuePacket(uint16(1000+i), 1280))
	}
	go func() { b.Write(wire); b.Close() }()
	for i := 0; i < count; i++ {
		select {
		case got := <-received:
			if !bytes.Equal(got, queuePacket(uint16(1000+i), 1280)) {
				t.Fatal("borrowed record changed or reordered after refill", i)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("record delivery stalled", i)
		}
	}
	select {
	case <-c.done:
	case <-time.After(time.Second):
		t.Fatal("reader did not finish")
	}
	if borrowed == 0 {
		t.Fatal("complete buffered records were not borrowed")
	}
}

func TestServerBorrowedRecordFlushesBeforeTruncatedHeader(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(a)
	defer c.CloseWithError(0, "done")
	defer b.Close()
	got := make(chan []byte, 1)
	c.packetHandler <- func(batch [][]byte) error {
		for _, record := range batch {
			got <- append([]byte(nil), record[2:]...)
		}
		return nil
	}
	packet := queuePacket(1000, 60)
	wire := append(appendRecord(nil, recordIP, packet), recordIP, 0)
	go func() { b.Write(wire); b.Close() }()
	select {
	case p := <-got:
		if !bytes.Equal(p, packet) {
			t.Fatal("preceding record corrupted")
		}
	case <-time.After(time.Second):
		t.Fatal("record held behind incomplete header")
	}
	select {
	case <-c.done:
	case <-time.After(time.Second):
		t.Fatal("truncated header did not terminate reader")
	}
	if c.failure() != io.ErrUnexpectedEOF {
		t.Fatal("truncated header error changed", c.failure())
	}
}
