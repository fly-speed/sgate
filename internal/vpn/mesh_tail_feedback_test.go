package vpn

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

// The last frame on a route may be the only witness to a missing frame.
// Exercise the actual timer without sending another packet to drive it.
func TestMeshSingleWitness(t *testing.T) {
	for _, tc := range []struct {
		name     string
		arrivals []uint64
		missing  uint64
	}{
		{"first", []uint64{2}, 1},
		{"penultimate", []uint64{1, 3}, 2},
		{"reordered", []uint64{1, 3, 2}, 0},
		{"two witnesses", []uint64{1, 3, 4}, 2},
		{"no loss", []uint64{1, 2, 3}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			conn := newRecordConnection(a)
			defer conn.CloseWithError(0, "end")
			l := &overlayLink{conn: conn, meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
			l.meshQUIC.rtt.Store(1000)
			var mu sync.Mutex
			var w meshSmallWindow
			var timer meshGapTimer
			defer timer.stop(&mu)
			mu.Lock()
			for _, seq := range tc.arrivals {
				w.accept(seq)
				w.feedbackAt(l, time.Now())
				timer.start(&mu, &w, l)
			}
			premature := len(l.probes) != 0 && tc.name != "two witnesses"
			mu.Unlock()
			if premature {
				t.Fatal("premature feedback")
			}
			if tc.missing == 0 {
				time.Sleep(70 * time.Millisecond)
				if len(l.probes) != 0 {
					t.Fatal("feedback for healed gap")
				}
				return
			}
			select {
			case f := <-l.probes:
				if binary.BigEndian.Uint64(f[1:]) != tc.missing || binary.BigEndian.Uint64(f[9:]) != tc.missing {
					t.Fatal(f)
				}
				mu.Lock()
				w.accept(tc.missing)
				mu.Unlock()
			case <-time.After(300 * time.Millisecond):
				t.Fatal("no feedback after route went silent")
			}
			time.Sleep(70 * time.Millisecond)
			if len(l.probes) != 0 {
				t.Fatal("duplicate feedback")
			}
		})
	}
}

// Lose a contiguous burst and its first NACK. Both sides see the same
// replay clock, including when no new data arrives on the old path.
func TestMeshRetiringBurstReplay(t *testing.T) {
	const lost = 48
	c := new(smallCapture)
	m := new(meshQUICMetrics)
	m.rtt.Store(20000)
	m.cwnd.Store(65536)
	h := &meshHistory{requests: make(chan meshGap, 4)}
	l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
	var s meshSmallSender
	var w meshSmallWindow
	at := time.Unix(100, 0)
	got := 0
	deliver := func(f []byte, now time.Time) {
		group, ok := w.decode(f, 1280, nil, m)
		if !ok {
			t.Fatal("bad repair")
		}
		got += len(group)
		w.feedbackAt(l, now)
	}
	for i := 0; i < lost+2; i++ {
		p := smallPacket("10.77.1.1", "10.77.2.1")
		if _, err := s.send(l, [][]byte{p}, at.Add(time.Duration(i-lost-1)*10*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if i == 0 || i == lost+1 {
			deliver(c.frames[i], at)
		}
	}
	if len(l.probes) != 1 {
		t.Fatal("missing initial feedback")
	}
	<-l.probes
	feedback := map[int][][]byte{}
	wakeups := 0
	for ms := 0; ms <= 500; ms += 6 {
		now := at.Add(time.Duration(ms) * time.Millisecond)
		if due := w.nextGapCheck(); !due.IsZero() && !due.After(now) {
			wakeups++
			w.feedbackAt(l, now)
		}
		for len(l.probes) > 0 {
			feedback[ms+24] = append(feedback[ms+24], <-l.probes)
		}
		for _, req := range feedback[ms] {
			h.request(req)
		}
		n := len(c.frames)
		h.retry(l, now)
		for _, f := range c.frames[n:] {
			deliver(f, now)
		}
		if got == lost+2 {
			t.Logf("complete_ms=%d timer_checks=%d feedback=%d repairs=%d", ms, wakeups, m.gapRequests.Load(), m.gapRetries.Load())
			if ms > 220 || m.gapRequests.Load() > 2 || m.gapRetries.Load() != lost/2 {
				t.Fatal("slow or excessive recovery")
			}
			return
		}
	}
	t.Fatal("incomplete recovery", got)
}

func TestMeshGapCancelAndPacing(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	conn := newRecordConnection(a)
	defer conn.CloseWithError(0, "end")
	l := &overlayLink{conn: conn, meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
	var mu sync.Mutex
	var w meshSmallWindow
	var timer meshGapTimer
	defer timer.stop(&mu)
	mu.Lock()
	defer mu.Unlock()
	now := time.Now()
	w.accept(1)
	w.accept(25)
	w.feedbackAt(l, now)
	timer.start(&mu, &w, l)
	if len(l.probes) != 1 || timer.timer == nil {
		t.Fatal("missing initial check")
	}
	<-l.probes
	w.accept(12) // partial progress must not re-request the entire burst
	w.feedbackAt(l, now.Add(150*time.Millisecond))
	if len(l.probes) != 1 {
		t.Fatal("missing feedback")
	}
	f := <-l.probes
	if binary.BigEndian.Uint64(f[1:]) != 2 || binary.BigEndian.Uint64(f[9:]) != 9 {
		t.Fatal(f)
	}
	for i := uint64(3); i <= 24; i++ {
		w.accept(i)
	}
	timer.start(&mu, &w, l)
	if timer.timer == nil || w.count == 0 {
		t.Fatal("forgot earlier missing frame")
	}
	w.accept(2)
	timer.start(&mu, &w, l)
	if timer.timer != nil || w.count != 0 || w.finalCount != 0 {
		t.Fatal("wakeup after full recovery")
	}
}

func TestMeshBurstFirstResponse(t *testing.T) {
	for _, partial := range []bool{false, true} {
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
		l.meshQUIC.rtt.Store(20000)
		var w meshSmallWindow
		now := time.Unix(100, 0)
		w.accept(1)
		w.accept(26)
		w.feedbackAt(l, now)
		if len(l.probes) != 1 {
			t.Fatal("missing feedback")
		}
		<-l.probes
		if partial {
			w.accept(12)
		}
		w.feedbackAt(l, now.Add(45*time.Millisecond))
		if len(l.probes) != 0 {
			t.Fatal("premature retry")
		}
		w.feedbackAt(l, now.Add(46*time.Millisecond))
		last := uint64(25)
		if partial {
			if len(l.probes) != 0 || w.nextGapCheck() != now.Add(82*time.Millisecond) {
				t.Fatal("partial repair not paced")
			}
			w.feedbackAt(l, now.Add(82*time.Millisecond))
			last = 9
		}
		if len(l.probes) != 1 {
			t.Fatal("missing retry")
		}
		f := <-l.probes
		if binary.BigEndian.Uint64(f[1:]) != 2 || binary.BigEndian.Uint64(f[9:]) != last {
			t.Fatal(f)
		}
	}
}
