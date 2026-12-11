package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"
)

type budgetControlConn struct {
	net.Conn
	acknowledge func([]byte)
}

func (c budgetControlConn) Write(p []byte) (int, error)      { c.acknowledge(p); return len(p), nil }
func (c budgetControlConn) SetWriteDeadline(time.Time) error { return nil }

func TestUDPControlRetriesAfterLongLossBurst(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &udpConnection{ctx: ctx, reliable: &udpReliableControl{acks: make(chan uint32, 8)}, writeDeadline: time.Now().Add(5 * time.Second)}
	started := time.Now()
	attempts := 0
	c.raw = budgetControlConn{acknowledge: func(p []byte) {
		attempts++
		if time.Since(started) > 2*time.Second {
			c.reliable.acks <- binary.BigEndian.Uint32(p[udpHeaderSize:])
		}
	}}
	n, err := c.writeUDPControl([]byte("authenticated control"))
	if err != nil || n != len("authenticated control") {
		t.Fatalf("did not recover after burst: n=%d err=%v", n, err)
	}
	if attempts < 4 {
		t.Fatalf("expected retries beyond original three attempts, got %d", attempts)
	}
}

func TestUDPControlHonorsShortWriteBudget(t *testing.T) {
	c := &udpConnection{ctx: context.Background(), reliable: &udpReliableControl{acks: make(chan uint32, 1)}, writeDeadline: time.Now().Add(80 * time.Millisecond)}
	attempts := 0
	c.raw = budgetControlConn{acknowledge: func([]byte) { attempts++ }}
	started := time.Now()
	_, err := c.writeUDPControl([]byte("control"))
	if err == nil || attempts != 1 || time.Since(started) > time.Second {
		t.Fatalf("budget ignored: attempts=%d err=%v", attempts, err)
	}
}

func TestUDPControlStreamsLargeWrites(t *testing.T) {
	c := &udpConnection{ctx: context.Background(), reliable: &udpReliableControl{acks: make(chan uint32, 8)}}
	message := bytes.Repeat([]byte("certificate-chain-and-address-advertisement"), 300)
	var received []byte
	var last uint32
	c.raw = budgetControlConn{acknowledge: func(packet []byte) {
		if len(packet) > udpFrameMax {
			t.Fatalf("oversized DTLS frame: %d", len(packet))
		}
		sequence := binary.BigEndian.Uint32(packet[udpHeaderSize:])
		if sequence != last+1 {
			t.Fatalf("unexpected control sequence %d after %d", sequence, last)
		}
		last = sequence
		received = append(received, packet[udpHeaderSize+4:]...)
		c.reliable.acks <- sequence
	}}
	n, err := c.writeUDPControl(message)
	if err != nil || n != len(message) || !bytes.Equal(received, message) || last < 2 {
		t.Fatalf("large control write failed: n=%d frames=%d err=%v", n, last, err)
	}
}
func TestUDPControlLargeWriteSharesDeadlineAndReturnsPartialCount(t *testing.T) {
	c := &udpConnection{ctx: context.Background(), reliable: &udpReliableControl{acks: make(chan uint32, 8)}, writeDeadline: time.Now().Add(100 * time.Millisecond)}
	calls := 0
	c.raw = budgetControlConn{acknowledge: func(packet []byte) {
		calls++
		if calls == 1 {
			c.reliable.acks <- binary.BigEndian.Uint32(packet[udpHeaderSize:])
		}
	}}
	start := time.Now()
	n, err := c.writeUDPControl(bytes.Repeat([]byte{1}, 2*udpFrameMax))
	if n != udpFrameMax-udpHeaderSize-4 || !os.IsTimeout(err) || time.Since(start) > time.Second {
		t.Fatalf("large write budget/partial count: n=%d err=%v", n, err)
	}
}
