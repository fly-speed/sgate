package vpn

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestTCPServerReceivesFullTLSBatch(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(&bufferedConnection{Conn: a, reader: bufio.NewReader(a)})
	defer c.CloseWithError(0, "done")
	defer b.Close()
	received := make(chan [][]byte, 2)
	c.packetHandler <- func(batch [][]byte) error {
		copyOfBatch := make([][]byte, len(batch))
		for i, p := range batch {
			copyOfBatch[i] = bytes.Clone(p)
		}
		received <- copyOfBatch
		return nil
	}
	var wire []byte
	for i := 0; i < 12; i++ {
		wire = appendRecord(wire, recordIP, queuePacket(uint16(1000+i), 1280))
	}
	go func() { b.Write(wire) }()
	select {
	case batch := <-received:
		if len(batch) != 12 {
			t.Fatal("split one bounded TLS batch", len(batch))
		}
		for i, p := range batch {
			if len(p) != 1282 || p[0] != 2 || p[1] != 0 || !bytes.Equal(p[2:], queuePacket(uint16(1000+i), 1280)) {
				t.Fatal("changed or reordered record", i)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("batch stalled")
	}
}

func TestTCPServerFlushesBeforeIncompleteFollowingRecord(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(&bufferedConnection{Conn: a, reader: bufio.NewReader(a)})
	defer c.CloseWithError(0, "done")
	defer b.Close()
	delivered := make(chan []byte, 2)
	c.packetHandler <- func(batch [][]byte) error {
		for _, p := range batch {
			delivered <- bytes.Clone(p[2:])
		}
		return nil
	}
	first, second := queuePacket(1000, 1280), queuePacket(2000, 1280)
	tail := appendRecord(nil, recordIP, second)
	wire := append(appendRecord(nil, recordIP, first), tail[:13]...)
	release := make(chan struct{})
	go func() {
		if _, err := b.Write(wire); err != nil {
			return
		}
		<-release
		b.Write(tail[13:])
	}()
	select {
	case got := <-delivered:
		if !bytes.Equal(got, first) {
			close(release)
			t.Fatal("first IP changed")
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("waited for missing bytes before delivering complete IP")
	}
	close(release)
	select {
	case got := <-delivered:
		if !bytes.Equal(got, second) {
			t.Fatal("split IP changed")
		}
	case <-time.After(time.Second):
		t.Fatal("split record stalled")
	}
}

func TestTCPServerBorrowedViewsSurviveLargeBufferRefill(t *testing.T) {
	a, b := net.Pipe()
	c := newServerRecordConnection(&bufferedConnection{Conn: a, reader: bufio.NewReader(a)})
	defer c.CloseWithError(0, "done")
	defer b.Close()
	received := make(chan []byte, 40)
	c.packetHandler <- func(batch [][]byte) error {
		if len(batch) > reliableBatchPackets {
			return io.ErrShortBuffer
		}
		for _, p := range batch {
			if cap(p) == len(p) {
				extended := append(p, 0xff)
				extended[len(p)] = 0xaa
			}
			received <- bytes.Clone(p[2:])
		}
		return nil
	}
	var wire []byte
	for i := 0; i < 40; i++ {
		wire = appendRecord(wire, recordIP, queuePacket(uint16(1000+i), 1280))
	}
	go func() { b.Write(wire); b.Close() }()
	for i := 0; i < 40; i++ {
		select {
		case got := <-received:
			if !bytes.Equal(got, queuePacket(uint16(1000+i), 1280)) {
				t.Fatal("refill changed record", i)
			}
		case <-time.After(time.Second):
			t.Fatal("lost record", i)
		}
	}
}
