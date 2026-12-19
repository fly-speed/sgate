package vpn

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

func TestMeshSilentGapFeedback(t *testing.T) {
	for _, mode := range []string{"silent", "healed", "stop", "closed", "no gap"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			c := newRecordConnection(a)
			defer c.CloseWithError(0, "done")
			l := &overlayLink{conn: c, probes: make(chan []byte, 8), meshQUIC: new(meshQUICMetrics)}
			l.meshQUIC.rtt.Store(1000)
			var w meshSmallWindow
			var mu sync.Mutex
			var timer meshGapTimer
			defer timer.stop(&mu)
			mu.Lock()
			w.accept(1)
			if mode != "no gap" {
				w.accept(5)
			}
			w.feedbackAt(l, time.Now())
			timer.start(&mu, &w, l)
			if mode == "no gap" {
				armed := timer.timer != nil
				mu.Unlock()
				if armed {
					t.Fatal("healthy path armed timer")
				}
				return
			}
			if len(l.probes) != 1 {
				mu.Unlock()
				t.Fatal("no initial request")
			}
			<-l.probes // discard the request, no more new frames arrive
			if mode == "healed" {
				for n := uint64(2); n <= 4; n++ {
					w.accept(n)
				}
			}
			if mode == "closed" {
				c.CloseWithError(0, "disconnect")
			}
			mu.Unlock()
			if mode == "stop" {
				timer.stop(&mu)
			}
			if mode == "silent" {
				for i := 0; i < 2; i++ {
					select {
					case req := <-l.probes:
						if binary.BigEndian.Uint64(req[1:]) != 2 || binary.BigEndian.Uint64(req[9:]) != 4 {
							t.Fatal("changed gap")
						}
					case <-time.After(time.Second):
						t.Fatal("missing silent path recheck")
					}
				}
			}
			time.Sleep(65 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			if len(l.probes) > 0 || timer.timer != nil {
				t.Fatal("unexpected retry or periodic timer")
			}
		})
	}
}

func TestMeshTailUnderLoss(t *testing.T) {
	for _, mode := range []string{"pressure", "normal", "revoked", "fallback"} {
		t.Run(mode, func(t *testing.T) {
			stream := &meshRepairTestStream{short: mode == "fallback"}
			h := &meshHistory{reliable: stream}
			capture := new(smallCapture)
			m := new(meshQUICMetrics)
			m.cwnd.Store(3600)
			now := time.Now()
			l := &overlayLink{conn: capture, meshQUIC: m, history: h}
			var s meshSmallSender
			for i := 0; i < 2; i++ {
				if _, err := s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "normal" {
				m.lastLoss.Store(now.UnixNano())
			}
			if mode == "revoked" {
				l.allow = func([]byte) bool { return false }
			}
			idle := meshIdleRepair{tail: now}
			idle.wake(l, s.seq, now.Add(41*time.Millisecond))
			n := 0
			readMeshRepairs(&stream.buf, func(data [][]byte) {
				n++
				if data[0][1] != 1 || binary.BigEndian.Uint64(data[0][2:]) != 2 {
					t.Fatal("sequence")
				}
			})
			if n != map[string]int{"pressure": 1}[mode] || len(capture.frames)-2 != map[string]int{"normal": 2, "fallback": 2}[mode] {
				t.Fatalf("stream %d datagrams %d", n, len(capture.frames)-2)
			}
		})
	}
}

// A route becomes idle after a burst. The first NACK is itself lost.
// Replay exactly the same frames with arrival-only and timed feedback.
func TestMeshSwitchSilenceReplay(t *testing.T) {
	for _, timed := range []bool{false, true} {
		a, b := net.Pipe()
		defer b.Close()
		conn := newRecordConnection(a)
		defer conn.CloseWithError(0, "end")
		m := new(meshQUICMetrics)
		m.cwnd.Store(64000)
		m.rtt.Store(20000)
		h := &meshHistory{requests: make(chan meshGap, 4)}
		capture := new(smallCapture)
		tx := &overlayLink{conn: capture, history: h, meshQUIC: m}
		rx := &overlayLink{conn: conn, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
		var s meshSmallSender
		var w meshSmallWindow
		var mu sync.Mutex
		var timer meshGapTimer
		defer timer.stop(&mu)
		seen := map[byte]bool{}
		read := func(f []byte) {
			mu.Lock()
			defer mu.Unlock()
			group, ok := w.decode(f, 1280, nil, m)
			if !ok {
				t.Fatal("decode")
			}
			for _, p := range group {
				if seen[p[28]] {
					t.Fatal("duplicate")
				}
				seen[p[28]] = true
			}
			w.feedbackAt(rx, time.Now())
			if timed {
				timer.start(&mu, &w, rx)
			}
		}
		for i := 0; i < 24; i++ {
			p := smallPacket("10.77.1.1", "10.77.2.1")
			p[28] = byte(i)
			if _, err := s.send(tx, [][]byte{p}, time.Now()); err != nil {
				t.Fatal(err)
			}
			if i < 4 || i >= 22 {
				read(capture.frames[i])
			}
		}
		select {
		case <-rx.probes:
		default:
			t.Fatal("expected initial request")
		}
		if timed {
			for deadline := time.Now().Add(850 * time.Millisecond); time.Now().Before(deadline) && len(seen) < 24; {
				select {
				case req := <-rx.probes:
					h.request(req)
				default:
				}
				n := len(capture.frames)
				h.retry(tx, time.Now())
				for _, f := range capture.frames[n:] {
					read(f)
				}
				time.Sleep(6 * time.Millisecond)
			}
		}
		timer.stop(&mu)
		t.Logf("timed=%v delivered=%d/24 repairs=%d", timed, len(seen), len(capture.frames)-24)
		if (timed && len(seen) != 24) || (!timed && len(seen) != 6) {
			t.Fatal("silent path recovery")
		}
	}
}

func BenchmarkMeshGapCancel(b *testing.B) {
	var mu sync.Mutex
	var timer meshGapTimer
	var w meshSmallWindow
	l := new(overlayLink)
	defer timer.stop(&mu)
	w.checks[0] = meshGapCheck{meshGap: meshGap{first: 2, last: 2}, due: time.Now().Add(time.Hour)}
	for i := 0; i < b.N; i++ {
		w.count = 1
		timer.start(&mu, &w, l)
		w.count = 0
		timer.start(&mu, &w, l)
	}
}

func BenchmarkMeshTailTimer(b *testing.B) {
	var r meshIdleRepair
	defer r.stop()
	s := meshSmallSender{saved: time.Now(), streak: 4}
	for i := 0; i < b.N; i++ {
		s.saved = s.saved.Add(8 * time.Millisecond)
		r.sent(&s)
	}
}

func TestMeshHealedTimerMoves(t *testing.T) {
	var mu sync.Mutex
	var timer meshGapTimer
	var w meshSmallWindow
	l := new(overlayLink)
	defer timer.stop(&mu)
	mu.Lock()
	defer mu.Unlock()
	now := time.Now()
	w.checked = 7
	w.accept(8)
	w.count = 2
	for i, n := range []uint64{2, 6} {
		w.checks[i] = meshGapCheck{meshGap: meshGap{first: n, last: n}, due: now.Add(time.Duration(i+1) * time.Hour)}
	}
	timer.start(&mu, &w, l)
	orig := timer.timer
	w.accept(2)
	timer.start(&mu, &w, l)
	if timer.timer != orig || timer.deadline != w.checks[1].due {
		t.Fatal("obsolete wake retained")
	}
	w.checks[1].due = now.Add(time.Hour)
	timer.start(&mu, &w, l)
	if timer.deadline != w.checks[1].due {
		t.Fatal("earlier repair delayed")
	}
	w.accept(6)
	timer.start(&mu, &w, l)
	if timer.timer != nil {
		t.Fatal("healed timer armed")
	}
}

func TestMeshTailTimerCoalesces(t *testing.T) {
	var r meshIdleRepair
	defer r.stop()
	now := time.Now()
	s := meshSmallSender{saved: now, streak: 4}
	r.sent(&s)
	s.saved = now.Add(12 * time.Millisecond)
	r.sent(&s)
	if r.tailArmed != now || r.tail != now.Add(52*time.Millisecond) {
		t.Fatal("incorrect silence deadline")
	}
	h := new(meshHistory)
	r.wake(&overlayLink{history: h}, 4, now.Add(40*time.Millisecond))
	if r.tick == nil || r.tail.IsZero() {
		t.Fatal("early tail repair")
	}
	h.pending = meshGap{first: 2, last: 2}
	r.next(h)
	r.sent(&s)
	if !r.fast || !r.tailArmed.IsZero() {
		t.Fatal("fast repair postponed")
	}
}

func TestMeshExhaustedFeedbackWake(t *testing.T) {
	var r meshIdleRepair
	defer r.stop()
	h := &meshHistory{pending: meshGap{1, 2}, requests: make(chan meshGap, 1)}
	h.cache[1].when = time.Now()
	h.cache[2].seq = 2 + meshHistorySize
	if r.next(h) != h.requests || r.tick != nil || h.busy() {
		t.Fatal("wake for exhausted feedback")
	}
	h.pending = meshGap{1, 3}
	h.cache[3].seq = 3
	if r.next(h) != nil || r.tick == nil || h.pending.first != 3 {
		t.Fatal("lost live suffix")
	}
}

func TestMeshTailTimerDenseBurst(t *testing.T) {
	for _, gap := range []time.Duration{8 * time.Millisecond, 11 * time.Millisecond} {
		var r meshIdleRepair
		now := time.Now()
		s := meshSmallSender{streak: 4}
		arms := 0
		for i := 0; i < 120; i++ {
			s.saved = now.Add(time.Duration(i) * gap)
			last := r.tailArmed
			r.sent(&s)
			if last != r.tailArmed {
				arms++
			}
			if !r.tail.Equal(s.saved.Add(40*time.Millisecond)) || s.saved.Sub(r.tailArmed) > 24*time.Millisecond {
				t.Fatal("wrong logical or physical deadline")
			}
		}
		t.Logf("gap=%s arms=%d for 120 batches", gap, arms)
		if gap == 8*time.Millisecond && arms != 30 || gap == 11*time.Millisecond && arms != 60 {
			t.Errorf("unexpected reset count %d", arms)
		}
		r.stop()
	}
}

func TestMeshDeferredExhaustedFeedbackWake(t *testing.T) {
	for _, live := range []bool{false, true} {
		var r meshIdleRepair
		defer r.stop()
		h := newMeshHistory(new(meshQUICMetrics))
		h.pending = meshGap{1, 1}
		h.deferredGap = meshGap{3, 4}
		h.deferredTail[0] = meshGap{7, 8}
		h.deferredTail[1] = meshGap{10, 10}
		for _, i := range []uint64{1, 3, 4, 7, 8, 10} {
			h.cache[i].seq = i + meshHistorySize
		}
		if live {
			h.cache[8].seq = 8
		}
		next := r.next(h)
		if live {
			if next != nil || h.pending != (meshGap{8, 8}) || h.deferredGap.first != 10 || !r.fast || r.tick == nil {
				t.Fatal("lost live deferred suffix", h.pending)
			}
		} else if next != h.requests || r.tick != nil || r.waiting != nil || h.busy() {
			t.Fatal("unnecessary wake", h.pending)
		}
	}
}
