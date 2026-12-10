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

// A short burst of missing heartbeats must not force a healthy VPN to rebuild.
func TestOverlayHeartbeatToleratesBurstAndDetectsLaterBlackhole(t *testing.T) {
	a, b := net.Pipe()
	c, remote := newRecordConnection(a), newRecordConnection(b)
	defer remote.CloseWithError(0, "test ended")
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rs, err := remote.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, rs)
	l := newOverlayTransportLink(c, st, &Stats{})
	l.heartbeat = 50 * time.Millisecond
	done := make(chan struct{})
	go func() {
		l.run(context.Background(), 1280, func([]byte) {}, func(peerMessage) error { return nil })
		close(done)
	}()
	heartbeat := func() {
		t.Helper()
		if err := writeJSONLimit(rs, peerMessage{Kind: "mesh-keepalive"}, 4096); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat()
	// Three lost opportunities, then authenticated control traffic resumes.
	time.Sleep(3 * l.heartbeat)
	heartbeat()
	time.Sleep(3 * l.heartbeat)
	heartbeat()
	select {
	case <-done:
		t.Fatal("short loss burst closed link")
	default:
	}
	// Writes in the other direction still succeed; only receive silence should
	// trigger failure, within six periods rather than the transport idle timer.
	started := time.Now()
	select {
	case <-done:
		elapsed := time.Since(started)
		if elapsed < 5*l.heartbeat || elapsed > 10*l.heartbeat {
			t.Fatalf("unexpected silence budget: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("blackhole was not detected")
	}
}

func TestMeshHeartbeatNegotiation(t *testing.T) {
	for _, tc := range []struct {
		hello meshHello
		want  time.Duration
	}{
		{meshHello{}, 0},
		{meshHello{FastHeartbeat: true}, 0},
		{meshHello{Heartbeat: true}, 5 * time.Second},
		{meshHello{Heartbeat: true, FastHeartbeat: true}, time.Second},
	} {
		if got := tc.hello.heartbeatInterval(); got != tc.want {
			t.Fatalf("%+v: got %v want %v", tc.hello, got, tc.want)
		}
	}
}

// Emulate a congested reliable stream while receive heartbeats remain healthy.
// Its write must be allowed to recover beyond the old two-second deadline.
type gatedHeartbeatControl struct {
	controlChannel
	gate <-chan struct{}
}

func (s gatedHeartbeatControl) Write(p []byte) (int, error) {
	<-s.gate
	return s.controlChannel.Write(p)
}
func TestOverlayHeartbeatWriteToleratesCongestion(t *testing.T) {
	a, b := net.Pipe()
	c, remote := newRecordConnection(a), newRecordConnection(b)
	defer remote.CloseWithError(0, "test ended")
	defer c.CloseWithError(0, "test ended")
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rs, err := remote.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, rs)
	gate := make(chan struct{})
	l := newOverlayTransportLink(c, gatedHeartbeatControl{st, gate}, &Stats{})
	l.heartbeat = time.Second
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { l.run(ctx, 1280, func([]byte) {}, func(peerMessage) error { return nil }); close(done) }()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if writeJSONLimit(rs, peerMessage{Kind: "mesh-keepalive"}, 4096) != nil {
					return
				}
			}
		}
	}()
	time.Sleep(3500 * time.Millisecond)
	close(gate)
	select {
	case <-done:
		t.Fatal("congestion closed healthy link before heartbeat budget")
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("congested writer did not stop")
	}
}
