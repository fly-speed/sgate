package vpn

import (
	"context"
	"encoding/binary"
	"net"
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
