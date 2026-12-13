package vpn

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestMeshReadWindow(t *testing.T) {
	var w meshReadWindow
	var m meshQUICMetrics
	now := time.Now()
	sample := func(n, size int, dt time.Duration) time.Duration {
		now = now.Add(dt)
		w.observe(now, n, 8, size)
		return w.delay(&m)
	}
	m.rtt.Store(60000)
	for range 8 {
		if sample(1, 1400, time.Millisecond) != 0 {
			t.Fatal("no negotiated stream")
		}
	}
	var rx atomic.Uint64
	m.streamRX.Store(&rx)
	if sample(1, 1400, time.Millisecond) != 0 {
		t.Fatal("UDP only")
	}
	rx.Store(5000)
	m.rtt.Store(1000)
	if sample(1, 1400, time.Millisecond) != 0 {
		t.Fatal("LAN")
	}
	m.rtt.Store(60000)
	if sample(1, 1400, time.Millisecond) != 16*time.Millisecond {
		t.Fatal("WAN cap")
	}
	if sample(8, 1400, time.Millisecond) != 0 {
		t.Fatal("full batch")
	}
	if sample(2, 1400, 16*time.Millisecond) == 0 {
		t.Fatal("did not resume after drain")
	}
	if sample(2, 1400, 12*time.Millisecond) != 0 {
		t.Fatal("stale TCP activity")
	}
	rx.Add(5000)
	if sample(1, 50, time.Millisecond) != 0 {
		t.Fatal("small datagram")
	}
	for range 4 {
		if sample(8, 1400, time.Millisecond) != 0 {
			t.Fatal("fast drain")
		}
	}
	if sample(5, 1400, time.Millisecond) != 0 {
		t.Fatal("fast link cooldown")
	}
	if sample(1, 1400, time.Second) != 0 {
		t.Fatal("idle reset")
	}
}
