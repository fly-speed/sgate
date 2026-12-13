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

func TestMeshSparseReadWindow(t *testing.T) {
	var w meshReadWindow
	var m meshQUICMetrics
	var rx atomic.Uint64
	m.streamRX.Store(&rx)
	m.rtt.Store(54000)
	now := time.Now()
	for i := range 4 {
		rx.Add(3000)
		w.observe(now.Add(time.Duration(i)*12*time.Millisecond), 3, 16, 1400)
	}
	if got := w.delay(&m); got != 23*time.Millisecond {
		t.Fatal(got)
	}
	rx.Add(12000)
	w.observe(now.Add(46*time.Millisecond), 8, 8, 1400)
	if got := w.delay(&m); got != 0 {
		t.Fatal(got)
	}
	w.observe(now.Add(48*time.Millisecond), 2, 16, 80)
	if got := w.delay(&m); got != 0 {
		t.Fatal(got)
	}
}

func TestMeshACKBetweenBulkReads(t *testing.T) {
	var w meshReadWindow
	var m meshQUICMetrics
	var rx atomic.Uint64
	m.rtt.Store(50000)
	m.streamRX.Store(&rx)
	now := time.Now()
	for range 3 {
		now = now.Add(10 * time.Millisecond)
		rx.Add(4000)
		w.observe(now, 4, 16, 1200)
		w.delay(&m)
	}
	w.observe(now.Add(time.Millisecond), 1, 16, 70)
	if w.delay(&m) != 0 {
		t.Fatal("small read delayed")
	}
	rx.Add(3000)
	w.observe(now.Add(12*time.Millisecond), 2, 16, 1100)
	if w.delay(&m) != 23*time.Millisecond {
		t.Fatal("lost warm batch")
	}
	w.observe(now.Add(13*time.Millisecond), 1, 16, 64)
	w.observe(now.Add(14*time.Millisecond), 1, 16, 64)
	w.observe(now.Add(15*time.Millisecond), 1, 16, 1400)
	if w.delay(&m) != 0 {
		t.Fatal("retained stale batch")
	}
}

func TestMeshReadWindowInteractive(t *testing.T) {
	var m meshQUICMetrics
	var rx atomic.Uint64
	m.streamRX.Store(&rx)
	m.rtt.Store(50000)
	m.localSYN.Store(true)
	now := time.Now()
	w := meshReadWindow{last: now, streak: 4, bulk: 2}
	for _, d := range []time.Duration{0, 100 * time.Millisecond, 200 * time.Millisecond} {
		w.last = now.Add(d)
		rx.Add(2400)
		want := 14 * time.Millisecond
		if d == 200*time.Millisecond {
			want = 23 * time.Millisecond
		}
		if got := w.delay(&m); got != want {
			t.Fatal(d, got, want)
		}
	}
}

func TestMeshReadBurstDrain(t *testing.T) {
	var w meshReadWindow
	var m meshQUICMetrics
	var rx atomic.Uint64
	m.rtt.Store(50000)
	m.streamRX.Store(&rx)
	now := time.Now()
	sample := func(n int) time.Duration {
		now = now.Add(time.Millisecond)
		rx.Add(12000)
		w.observe(now, n, 32, 1400)
		return w.delay(&m)
	}
	if sample(32) != 0 || sample(15) != 21*time.Millisecond || sample(25) != 15*time.Millisecond {
		t.Fatal("isolated full read suppressed aggregation")
	}
	for range 3 {
		if sample(32) != 0 {
			t.Fatal("blocked drain")
		}
	}
	if sample(15) != 0 {
		t.Fatal("missing fast link cooldown")
	}
}
