package vpn

import (
	"testing"
	"time"
)

// Simulate a delayed reverse path. The receiver sees a burst larger than
// one feedback frame before the old route goes quiet.
func TestMeshLongFeedback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rtt, age time.Duration
		revoke   bool
		want     int
	}{
		{"late", 500 * time.Millisecond, 1800 * time.Millisecond, false, 80},
		{"normal", 50 * time.Millisecond, 1800 * time.Millisecond, false, 0},
		{"expired", time.Second, 3 * time.Second, false, 0},
		{"revoked", 500 * time.Millisecond, 1800 * time.Millisecond, true, 0},
		{"immediate", 50 * time.Millisecond, 500 * time.Millisecond, false, 80},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := new(smallCapture)
			h := &meshHistory{requests: make(chan meshGap, 4)}
			m := new(meshQUICMetrics)
			m.cwnd.Store(65536)
			m.rtt.Store(uint64(tc.rtt.Microseconds()))
			l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
			var s meshSmallSender
			var w meshSmallWindow
			start := time.Now()
			p := smallPacket("10.77.1.1", "10.77.2.1")
			for i := 1; i <= 82; i++ {
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, start.Add(time.Duration(i)*5*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				if i != 1 && i != 82 {
					continue
				}
				if _, ok := w.decode(c.frames[i-1], 1280, nil, m); !ok {
					t.Fatal(i)
				}
				w.feedbackAt(l, start.Add(tc.age))
			}
			if len(l.probes) != 2 {
				t.Fatalf("got %d requests for 80 missing frames", len(l.probes))
			}
			for len(l.probes) > 0 {
				h.request(<-l.probes)
			}
			if tc.revoke {
				l.allow = func([]byte) bool { return false }
			}
			for i := 0; i < 60; i++ {
				h.retry(l, start.Add(tc.age+time.Duration(i)*6*time.Millisecond))
			}
			got := 0
			for _, f := range c.frames[82:] {
				group, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("invalid repair")
				}
				for _, q := range group {
					if int(q[28]) != got+2 {
						t.Fatalf("unexpected frame %d at %d", q[28], got)
					}
					got++
				}
			}
			if got != tc.want {
				t.Fatalf("recovered %d want %d", got, tc.want)
			}
		})
	}
}

func TestMeshSplitBounds(t *testing.T) {
	for _, n := range []uint64{63, 64, 65, 66, 80, 127, 128, 129, 256} {
		var w meshSmallWindow
		m := new(meshQUICMetrics)
		l := &overlayLink{probes: make(chan []byte, 4), meshQUIC: m}
		w.accept(1)
		w.accept(n + 2)
		w.feedbackAt(l, time.Now())
		if n >= 65 && n <= 128 {
			// The single-frame suffix has an earlier recheck deadline.
			a, b := w.checks[0].meshGap, w.checks[1].meshGap
			if a.first > b.first {
				a, b = b, a
			}
			if len(l.probes) != 2 || w.checked != n+1 || m.splitGaps.Load() != 1 || a != (meshGap{2, 65}) || b != (meshGap{66, n + 1}) {
				t.Fatalf("missing %d split", n)
			}
		} else if len(l.probes) > 1 || m.splitGaps.Load() != 0 {
			t.Fatalf("unbounded jump %d", n)
		}
	}
}

func TestMeshIdleBlockedACK(t *testing.T) {
	m := new(meshQUICMetrics)
	m.cwnd.Store(2400)
	m.inflight.Store(2000)
	m.rtt.Store(180000)
	var r meshIdleRepair
	now := time.Now()
	check := func(want, expiry int) {
		t.Helper()
		if got := r.pendingDelay(m, now.Add(time.Duration(expiry)*time.Millisecond), now); got != time.Duration(want)*time.Millisecond {
			t.Fatalf("delay %s want %d ms", got, want)
		}
	}
	check(20, 1000)
	check(50, 1000)
	check(25, 25)
	m.acked.Add(1)
	check(20, 1000)
	m.inflight.Store(0)
	check(6, 1000)
	m.inflight.Store(2000)
	check(20, 1000)
	m.rtt.Store(50000)
	checkDuration := r.pendingDelay(m, now.Add(time.Second), now)
	if checkDuration != 12500*time.Microsecond {
		t.Fatal(checkDuration)
	}
}

// One delivered successor or an authenticated final sequence marker must
// cover the same hole even if the old path immediately goes silent.
func TestMeshQuietTransition(t *testing.T) {
	for _, marker := range []bool{false, true} {
		for _, n := range []uint64{65, 66, 127, 128} {
			var w meshSmallWindow
			l := &overlayLink{probes: make(chan []byte, 4), meshQUIC: new(meshQUICMetrics)}
			for i := uint64(1); i <= 5; i++ {
				w.accept(i)
				w.feedbackAt(l, time.Now())
			}
			wantHigh := 6 + n
			if marker {
				wantHigh = 5
				w.tailGap(l, 5+n, time.Now())
			} else {
				w.accept(6 + n)
				w.feedbackAt(l, time.Now())
			}
			if w.checked != 5+n || len(l.probes) != 2 || w.count != 2 || w.high != wantHigh {
				t.Errorf("marker=%v n=%d checked=%d requests=%d", marker, n, w.checked, len(l.probes))
				continue
			}
			h := meshHistory{requests: make(chan meshGap, 2)}
			h.request(<-l.probes)
			h.request(<-l.probes)
			if len(h.requests) != 2 || <-h.requests != (meshGap{6, 69}) || <-h.requests != (meshGap{70, 5 + n}) {
				t.Fatal("wrong repair ranges")
			}
			if w.tailGap(l, 5+n, time.Now()) {
				t.Fatal("duplicate marker")
			}
		}
	}
}

func TestMeshQuietRepairTimer(t *testing.T) {
	var r meshIdleRepair
	defer r.stop()
	h := &meshHistory{pending: meshGap{2, 3}, requests: make(chan meshGap, 1)}
	r.next(h)
	if !r.fast || r.tick == nil {
		t.Fatal("no repair deadline")
	}
	h.pending.first = 4
	r.next(h)
	if r.fast || r.tick != nil {
		t.Fatal("obsolete wake after synchronous repair")
	}
}

// A reliable final-sequence record is a hint. It must never make a
// forged jump authoritative, consume the last check, or bypass a hole.
func TestMeshQuietMarkerBounds(t *testing.T) {
	for _, mode := range []string{"empty", "interior", "busy", "large", "overlap"} {
		t.Run(mode, func(t *testing.T) {
			var w meshSmallWindow
			l := &overlayLink{probes: make(chan []byte, 4), meshQUIC: new(meshQUICMetrics)}
			if mode != "empty" {
				w.accept(1)
			}
			n := uint64(65)
			switch mode {
			case "interior":
				w.accept(3)
			case "busy":
				w.count = len(w.checks) - 1
			case "large":
				n = 129
			case "overlap":
				w.witnessed = w.high + 1
			}
			before := w
			if w.tailGap(l, w.high+n, time.Now()) || len(l.probes) != 0 || w != before {
				t.Fatal("out of bounds marker changed window")
			}
		})
	}
}

func TestMeshQuietExpiredMark(t *testing.T) {
	st := new(meshRepairTestStream)
	h := &meshHistory{witness: true, reliable: st}
	l := &overlayLink{meshQUIC: new(meshQUICMetrics)}
	now := time.Now()
	h.cache[1] = meshHistoryFrame{seq: 1, when: now}
	h.markTail(l, 1, now.Add(meshDrainTTL))
	h.markTail(l, 1+meshHistorySize, now)
	if st.buf.Len() != 0 || h.marked != 0 {
		t.Fatal("announced an expired or evicted batch")
	}
	h.markTail(l, 1, now)
	h.markTail(l, 1, now)
	if st.buf.Len() != 11 || h.marked != 1 {
		t.Fatal("missing or repeated announcement")
	}
}

func TestMeshQuietRestoreDeadline(t *testing.T) {
	var r meshIdleRepair
	defer r.stop()
	h := &meshHistory{pending: meshGap{1, 1}, requests: make(chan meshGap, 1)}
	r.next(h)
	saved := time.Now()
	r.sent(&meshSmallSender{saved: saved, streak: 4})
	h.pending.first++
	if r.next(h) != h.requests || r.fast || r.tick == nil || !r.tailArmed.Equal(saved) || !r.tail.Equal(saved.Add(40*time.Millisecond)) {
		t.Fatal("lost original tail deadline")
	}
}

func TestMeshSplitKeepsLongestDrain(t *testing.T) {
	m := new(meshQUICMetrics)
	m.rtt.Store(22000)
	l := &overlayLink{probes: make(chan []byte, 2), meshQUIC: m}
	var w meshSmallWindow
	w.accept(1)
	w.accept(72)
	before := time.Since(meshEpoch)
	w.feedbackAt(l, time.Now())
	// The first 64 frames need 16 + 22 + 90 ms. The remaining six
	// must not replace that deadline with their shorter 68 ms budget.
	got := time.Duration(m.burstDeadline.Load())
	if got < before+128*time.Millisecond || len(l.probes) != 2 {
		t.Fatalf("split deadline after %s, requests %d", got-before, len(l.probes))
	}
	w.requestGap(l, 73, 136)
	if m.burstDeadline.Load() != int64(got) {
		t.Fatal("unqueued request extended protection")
	}
}

func TestMeshBurstHint(t *testing.T) {
	for _, mode := range []string{"ok", "isolated", "old", "pto", "blocked", "unnegotiated", "busy", "queue", "sparse"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			m.lastLoss.Store(now.UnixNano())
			st := new(meshRepairTestStream)
			h := &meshHistory{witness: true, reliable: st}
			l := &overlayLink{history: h, meshQUIC: m, queue: make(chan *overlayPacket, 1)}
			for i := uint64(1); i <= 10; i++ {
				h.cache[i] = meshHistoryFrame{seq: i, when: now}
			}
			switch mode {
			case "isolated":
				m.previousLoss.Store(0)
			case "old":
				now = now.Add(201 * time.Millisecond)
			case "pto":
				m.consecutivePTO.Store(1)
			case "blocked":
				m.inflight.Store(63999)
			case "unnegotiated":
				h.witness = false
			case "busy":
				h.pending = meshGap{1, 2}
			case "queue":
				l.queue <- nil
			case "sparse":
				h.lastHintSeq = 1
			}
			h.hintBurst(l, 5, now)
			if mode != "ok" {
				if st.buf.Len() != 0 {
					t.Fatal("unexpected hint")
				}
				return
			}
			h.hintBurst(l, 10, now.Add(39*time.Millisecond))
			if h.marked != 0 || h.lastHintSeq != 4 || st.buf.Len() != 11 {
				t.Fatal("bad hint or pacing")
			}
			h.hintBurst(l, 10, now.Add(40*time.Millisecond))
			if h.marked != 0 || h.lastHintSeq != 9 || st.buf.Len() != 22 {
				t.Fatal("missing second hint")
			}
			h.markTail(l, 10, now.Add(41*time.Millisecond))
			if h.marked != 10 || st.buf.Len() != 33 {
				t.Fatal("retirement delayed")
			}
		})
	}
}
