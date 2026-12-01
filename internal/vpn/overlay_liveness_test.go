package vpn

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestOverlayHeartbeatDetectsSilentReliablePeer(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newRecordConnection(a)
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	l := newOverlayTransportLink(c, st, &Stats{})
	l.heartbeat = 20 * time.Millisecond
	// The underlay still accepts writes, but no authenticated control heartbeat
	// arrives. TCP keepalive / successful writes alone must not keep mesh alive.
	drained := make(chan struct{})
	go func() { io.Copy(io.Discard, b); close(drained) }()
	done := make(chan struct{})
	go func() {
		l.run(context.Background(), 1280, func([]byte) {}, func(peerMessage) error { return nil })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("silent peer did not time out")
	}
	if c.Context().Err() == nil {
		t.Fatal("timed-out transport remained connected")
	}
	b.Close()
	<-drained
}

func TestOverlayHeartbeatsKeepIdleReliableMeshAlive(t *testing.T) {
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, 2)
	links := make([]*overlayLink, 0, 2)
	for _, raw := range []net.Conn{a, b} {
		c := newRecordConnection(raw)
		st, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		l := newOverlayTransportLink(c, st, &Stats{})
		l.heartbeat = 20 * time.Millisecond
		links = append(links, l)
		go func(l *overlayLink) {
			l.run(ctx, 1280, func([]byte) {}, func(m peerMessage) error { return nil })
			done <- struct{}{}
		}(l)
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-done:
		t.Fatal("live idle mesh disconnected")
	case <-timer.C:
	}
	for _, l := range links {
		if l.conn.Context().Err() != nil {
			t.Fatal("live mesh closed")
		}
	}
	cancel()
	for range links {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("heartbeat shutdown blocked")
		}
	}
}
