// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package netctx

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type immediatePacket struct{ deadlines atomic.Int64 }

func (*immediatePacket) ReadFrom(p []byte) (int, net.Addr, error)  { p[0] = 42; return 1, nil, nil }
func (*immediatePacket) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (*immediatePacket) Close() error                              { return nil }
func (*immediatePacket) LocalAddr() net.Addr                       { return &net.UDPAddr{} }
func (p *immediatePacket) SetDeadline(time.Time) error             { p.deadlines.Add(1); return nil }
func (p *immediatePacket) SetReadDeadline(time.Time) error         { p.deadlines.Add(1); return nil }
func (p *immediatePacket) SetWriteDeadline(time.Time) error        { p.deadlines.Add(1); return nil }

func TestPacketCancellationReusableContext(t *testing.T) {
	raw := &immediatePacket{}
	c := NewPacketConn(raw)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var b [1]byte
	for i := 0; i < 1000; i++ {
		if n, _, err := c.ReadFromContext(context.WithValue(ctx, i, i), b[:]); n != 1 || err != nil || b[0] != 42 {
			t.Fatalf("read %d: %d %v", i, n, err)
		}
		if n, err := c.WriteToContext(ctx, b[:], nil); n != 1 || err != nil {
			t.Fatalf("write: %d %v", n, err)
		}
	}
	if raw.deadlines.Load() != 0 {
		t.Fatal("normal I/O changed a socket deadline")
	}
	cancel()
	if _, _, err := c.ReadFromContext(ctx, b[:]); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled: %v", err)
	}
}

func TestPacketCancellationRestoresNextOperation(t *testing.T) {
	for i := 0; i < 50; i++ {
		a, b := pipe()
		c := NewPacketConn(a)
		ctx, cancel := context.WithCancel(context.Background())
		read := make(chan error, 1)
		go func() { var p [1]byte; _, _, err := c.ReadFromContext(ctx, p[:]); read <- err }()
		cancel()
		select {
		case err := <-read:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("cancelled read stuck")
		}
		go func() { _, err := b.WriteTo([]byte{42}, nil); read <- err }()
		next, stop := context.WithTimeout(context.Background(), time.Second)
		var p [1]byte
		n, _, err := c.ReadFromContext(next, p[:])
		stop()
		if n != 1 || p[0] != 42 || err != nil {
			t.Fatalf("next read inherited stale deadline: %d %v", n, err)
		}
		if err := <-read; err != nil {
			t.Fatal(err)
		}
		c.Close()
		b.Close()
	}
}

func TestPacketCancellationOldContextCannotInterruptNewRead(t *testing.T) {
	a, b := pipe()
	c := NewPacketConn(a)
	defer c.Close()
	defer b.Close()
	old, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := b.WriteTo([]byte{1}, nil); done <- err }()
	var p [1]byte
	if _, _, err := c.ReadFromContext(old, p[:]); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	next, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	go func() { var q [1]byte; _, _, err := c.ReadFromContext(next, q[:]); done <- err }()
	cancel()
	if _, err := b.WriteTo([]byte{2}, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("old cancellation affected new read: %v", err)
	}
}

func BenchmarkPacketContextIO(b *testing.B) {
	for _, shared := range []bool{false, true} {
		name := "background"
		ctx := context.Background()
		cancel := func() {}
		if shared {
			name = "shared-cancellable"
			ctx, cancel = context.WithCancel(ctx)
		}
		b.Run(name, func(b *testing.B) {
			c := NewPacketConn(&immediatePacket{})
			defer c.Close()
			var p [1]byte
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c.ReadFromContext(ctx, p[:])
				c.WriteToContext(ctx, p[:], nil)
			}
		})
		cancel()
	}
}
