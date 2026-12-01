package vpn

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/transport/v5"
)

type failExtraTCPNet struct {
	transport.Net
	calls atomic.Int32
}

func (n *failExtraTCPNet) DialTCP(network string, l, r *net.TCPAddr) (transport.TCPConn, error) {
	if n.calls.Add(1) > 1 {
		return nil, errors.New("extra TCP lane filtered")
	}
	return n.Net.DialTCP(network, l, r)
}
func stripeTCPPairs(t *testing.T, n int) ([]net.Conn, []net.Conn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var a, b []net.Conn
	for range n {
		x, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		y, err := listener.AcceptTCP()
		if err != nil {
			x.Close()
			t.Fatal(err)
		}
		a = append(a, x)
		b = append(b, y)
	}
	t.Cleanup(func() {
		for _, c := range append(a, b...) {
			c.Close()
		}
	})
	return a, b
}
func stopStripes(t *testing.T, conns ...*stripedConn) {
	t.Helper()
	for _, c := range conns {
		c.Close()
	}
	for _, c := range conns {
		select {
		case <-c.done:
		case <-time.After(time.Second):
			t.Error("striped keepalive did not stop")
		}
	}
}
func TestStripedTLSOrderedDuplexAndChunkBoundaries(t *testing.T) {
	a, b := stripeTCPPairs(t, 4)
	x, y := newStripedConn(a), newStripedConn(b)
	defer stopStripes(t, x, y)
	// Different sender chunk sizes must interoperate without negotiation.
	x.writeFrameMax, y.writeFrameMax = 4096, stripedFrameMax
	left := bytes.Repeat([]byte("left0123456789"), 13000)
	right := bytes.Repeat([]byte("rightfedcba"), 17000)
	errors := make(chan error, 4)
	go func() { _, err := x.Write(left); errors <- err }()
	go func() { _, err := y.Write(right); errors <- err }()
	go func() {
		p := make([]byte, len(left))
		_, err := io.ReadFull(y, p)
		if err == nil && !bytes.Equal(p, left) {
			err = io.ErrUnexpectedEOF
		}
		errors <- err
	}()
	go func() {
		p := make([]byte, len(right))
		_, err := io.ReadFull(x, p)
		if err == nil && !bytes.Equal(p, right) {
			err = io.ErrUnexpectedEOF
		}
		errors <- err
	}()
	for range 4 {
		select {
		case err := <-errors:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("striped duplex stalled")
		}
	}
}
func TestStripedTLSIdleKeepaliveDoesNotEnterByteStream(t *testing.T) {
	a, b := stripeTCPPairs(t, 4)
	x, y := newStripedConn(a), newStripedConn(b)
	defer stopStripes(t, x, y)
	got := make(chan byte, 1)
	go func() {
		var p [1]byte
		if _, err := io.ReadFull(y, p[:]); err == nil {
			got <- p[0]
		}
	}()
	select {
	case <-got:
		t.Fatal("heartbeat leaked into data")
	case <-time.After(2200 * time.Millisecond):
	}
	if _, err := x.Write([]byte{71}); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-got:
		if v != 71 {
			t.Fatal(v)
		}
	case <-time.After(time.Second):
		t.Fatal("idle lane did not resume")
	}
}
func TestStripedTLSRejectsBadSequenceAndLength(t *testing.T) {
	for _, tc := range []struct {
		seq  uint64
		size uint32
	}{{7, 1}, {0, stripedFrameMax + 1}, {0, 0}} {
		a, b := stripeTCPPairs(t, 2)
		y := newStripedConn(b)
		var h [12]byte
		binary.BigEndian.PutUint64(h[:8], tc.seq)
		binary.BigEndian.PutUint32(h[8:], tc.size)
		if _, err := a[0].Write(h[:]); err != nil {
			t.Fatal(err)
		}
		var p [1]byte
		if _, err := y.Read(p[:]); err == nil {
			t.Fatal("invalid lane framing accepted")
		}
		stopStripes(t, y)
	}
}
func TestStripedTLSDeadlineAndCloseUnblockCongestion(t *testing.T) {
	a, b := stripeTCPPairs(t, 4)
	for _, c := range a {
		c.(*net.TCPConn).SetWriteBuffer(1024)
	}
	for _, c := range b {
		c.(*net.TCPConn).SetReadBuffer(1024)
	}
	x := newStripedConn(a)
	defer stopStripes(t, x)
	x.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	done := make(chan error, 1)
	go func() { _, err := x.Write(make([]byte, 4<<20)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("congested writer ignored its deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("congested striped write hung")
	}
	if x.ctx.Err() == nil {
		t.Fatal("failed lane left composite active")
	}
}
