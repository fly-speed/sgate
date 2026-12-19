package quic

import (
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"testing"
)

func TestDatagramHandoffOrdering(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	c := Conn{datagramQueue: q}
	var calls int
	c.SetDatagramHandoff(func(p []byte) bool { calls++; return p[0] != 2 })
	push := func(b byte) { q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{b}}) }
	push(0)
	q.readers = 1
	push(1)
	if calls != 0 || len(q.rcvQueue) != 2 {
		t.Fatal("overtook queued data")
	}
	q.consume(2)
	push(1)
	push(2)
	push(3)
	if calls != 2 || len(q.rcvQueue) != 2 || q.rcvQueue[0][0] != 2 {
		t.Fatal("lost fallback")
	}
	q.consume(2)
	c.SetDatagramHandoff(nil)
	push(4)
	if calls != 2 || len(q.rcvQueue) != 1 {
		t.Fatal("still installed")
	}
}

func TestBorrowedDatagramLifetime(t *testing.T) {
	for _, mode := range []string{"queued", "accepted", "declined"} {
		t.Run(mode, func(t *testing.T) {
			q := newDatagramQueue(func() {}, utils.DefaultLogger)
			c := Conn{datagramQueue: q}
			packet := []byte{2, 41, 42, 99}
			f, n, err := c.frameParser.ParseBorrowedDatagramFrame(0x31, packet, 1)
			if err != nil || n != 3 || len(f.Data) != 2 || cap(f.Data) != 2 {
				t.Fatal(n, err)
			}
			called := false
			c.SetDatagramHandoff(func(b []byte) bool {
				called = true
				if &b[0] != &packet[1] {
					t.Fatal("unexpected copy")
				}
				return mode == "accepted"
			})
			if mode != "queued" {
				q.readers = 1
			}
			if err := c.handleDatagramFrame(f); err != nil {
				t.Fatal(err)
			}
			clear(packet)
			if called != (mode != "queued") {
				t.Fatal("wrong callback state")
			}
			if mode == "accepted" {
				if len(q.rcvQueue) != 0 {
					t.Fatal("accepted frame queued twice")
				}
			} else if len(q.rcvQueue) != 1 || len(q.rcvQueue[0]) != 2 || q.rcvQueue[0][0] != 41 || q.rcvQueue[0][1] != 42 {
				t.Fatal("queued frame aliased packet")
			}
		})
	}
}
