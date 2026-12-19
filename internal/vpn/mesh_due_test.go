package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// The first requests and the old route disappear together. No subsequent
// data packet is available to drive feedback before the old path retires.
func TestMeshSilentDueBatch(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		future, heal, pressure bool
		want                   int
	}{
		{"burst", false, false, false, 2}, {"pending", true, false, false, 1}, {"late-original", false, true, false, 1}, {"backpressure", false, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(200, 0)
			l := &overlayLink{probes: make(chan []byte, 8), meshQUIC: new(meshQUICMetrics)}
			w := meshSmallWindow{high: 9, checked: 8}
			for i := uint64(1); i <= 9; i += 2 {
				w.seen[i] = i
			}
			for i := uint64(2); i <= 8; i += 2 {
				start := now.Add(-meshRetryDelay(l))
				if tc.future && i > 2 {
					start = start.Add(time.Millisecond)
				}
				w.trackGap(l, start, i, i)
				<-l.probes
			}
			if tc.heal {
				w.accept(4)
			}
			if tc.pressure {
				l.probes = make(chan []byte, 2)
			}
			w.silentFeedback(l, now)
			if len(l.probes) != tc.want {
				t.Fatalf("got %d requests", len(l.probes))
			}
			for i := 1; i <= tc.want; i++ {
				p := <-l.probes
				if binary.BigEndian.Uint64(p[1:]) != uint64(2*i) || binary.BigEndian.Uint64(p[9:]) != uint64(2*i) {
					t.Fatal("range extended")
				}
			}
			if !tc.future && !tc.pressure {
				w.silentFeedback(l, now)
				if len(l.probes) != 2 {
					t.Fatal("remaining burst not recovered")
				}
				for i := 3; i <= 4; i++ {
					p := <-l.probes
					if binary.BigEndian.Uint64(p[1:]) != uint64(2*i) {
						t.Fatal("duplicate request")
					}
				}
			}
		})
	}
}

// Replay the same alternating losses with no data after sequence 33.
// Callbacks are at least 6 ms apart on the silent path.
func TestMeshQuietSwitchReplay(t *testing.T) {
	for _, paired := range []bool{false, true} {
		l := &overlayLink{probes: make(chan []byte, 24), meshQUIC: new(meshQUICMetrics)}
		now := time.Unix(200, 0)
		w := meshSmallWindow{high: 33, checked: 32}
		for i := uint64(1); i <= 33; i += 2 {
			w.seen[i] = i
		}
		for i := uint64(2); i <= 32; i += 2 {
			w.trackGap(l, now.Add(-meshRetryDelay(l)), i, i)
			<-l.probes // reverse burst drops initial feedback
		}
		turns := 0
		for w.count != 0 && turns < 20 {
			if paired {
				w.silentFeedback(l, now)
			} else {
				w.feedbackAt(l, now)
			}
			turns++
			now = now.Add(6 * time.Millisecond)
			for len(l.probes) > 0 {
				p := <-l.probes
				seq := binary.BigEndian.Uint64(p[1:])
				if seq == 0 || seq > 32 || seq%2 != 0 || seq != binary.BigEndian.Uint64(p[9:]) || !w.accept(seq) {
					t.Fatalf("invalid replay %d", seq)
				}
			}
		}
		for i := uint64(1); i <= 33; i++ {
			if w.seen[i] != i {
				t.Fatalf("missed %d", i)
			}
		}
		want := 16
		if paired {
			want = 4
		}
		if turns != want {
			t.Fatalf("got %d callbacks, want %d", turns, want)
		}
		t.Logf("paired=%t callbacks=%d lastFeedbackMs=%d", paired, turns, (turns-1)*6)
	}
}

// The retiring path loses alternating data frames, then drops both rounds
// of reverse feedback. No new data can drive the final checks.
func TestMeshSilentFinalReplay(t *testing.T) {
	for _, capacity := range []int{24, 8, 3} {
		l := &overlayLink{probes: make(chan []byte, capacity), meshQUIC: new(meshQUICMetrics)}
		w := meshSmallWindow{high: 33, checked: 32}
		start := time.Unix(200, 0)
		for i := uint64(1); i <= 33; i += 2 {
			w.accept(i)
		}
		for i := uint64(2); i <= 32; i += 2 {
			w.trackGap(l, start, i, i)
			<-l.probes
		}
		now := start.Add(meshRetryDelay(l))
		for w.count > 0 {
			w.silentFeedback(l, now)
			if len(l.probes) == 0 {
				t.Fatal("missing retry")
			}
			for len(l.probes) != 0 {
				<-l.probes
			}
			now = now.Add(6 * time.Millisecond)
		}
		now = start.Add(3 * meshRetryDelay(l))
		w.silentFeedback(l, now.Add(-time.Nanosecond))
		if len(l.probes) != 0 {
			t.Fatal("premature feedback")
		}
		turns, recovered := 0, 0
		for w.finalCount != 0 && turns < 20 {
			w.silentFeedback(l, now)
			turns++
			if len(l.probes) > map[int]int{24: 4, 8: 2, 3: 1}[capacity] {
				t.Fatal("feedback exceeded budget")
			}
			for len(l.probes) > 0 {
				p := <-l.probes
				seq := binary.BigEndian.Uint64(p[1:])
				if seq != uint64(2*recovered+2) || seq != binary.BigEndian.Uint64(p[9:]) || !w.accept(seq) {
					t.Fatalf("unexpected replay %d", seq)
				}
				recovered++
			}
			now = now.Add(6 * time.Millisecond)
		}
		t.Logf("capacity=%d recovered=%d callbacks=%d lastFeedbackMs=%d", capacity, recovered, turns, (turns-1)*6)
		if recovered != 16 || turns != map[int]int{24: 4, 8: 8, 3: 16}[capacity] {
			t.Errorf("incomplete or slow final repair")
		}
	}
}

func TestMeshSilentBudgetGuards(t *testing.T) {
	for _, mode := range []string{"empty", "busy", "late", "future", "range", "mixed", "witness"} {
		t.Run(mode, func(t *testing.T) {
			l := &overlayLink{probes: make(chan []byte, meshGapSlots+8), meshQUIC: new(meshQUICMetrics)}
			now := time.Unix(200, 0)
			w := meshSmallWindow{high: 11, checked: 10}
			w.seen[10] = 10
			w.head = len(w.checks) - 2
			for i := uint64(2); i <= 8; i += 2 {
				w.trackGap(l, now.Add(-meshRetryDelay(l)), i, i)
				<-l.probes
			}
			want := 2
			switch mode {
			case "empty":
				want = 4
			case "busy":
				l.probes <- nil
			case "late":
				w.accept(8)
			case "future":
				w.checks[1].due = now.Add(time.Millisecond)
			case "range":
				w.checks[1].last++
			case "mixed":
				want = 1
			case "witness":
				w.checked = 9
				w.seen[10] = 0
			}
			if got := w.silentBudget(l, now, true, mode == "mixed"); got != want {
				t.Fatalf("budget=%d want %d", got, want)
			}
		})
	}
}
