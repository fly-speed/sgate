package vpn

import (
	"sync"
	"time"
)

// A burst followed by silence (e.g. the old leg of a reroute) won't
// deliver another frame to drive the feedback loop. Only arm for gaps
// already confirmed by later sequences. Never request speculative data.
// All fields and the receive window are protected by the link's receiveMu.
type meshGapTimer struct {
	timer    *time.Timer // armed or callback waiting for receiveMu
	reusable *time.Timer // bound to this link and receive window
	closed   bool
	deadline time.Time
	witness  uint64
	confirm  time.Time
}

func (t *meshGapTimer) stop(mu *sync.Mutex) {
	mu.Lock()
	defer mu.Unlock()
	t.closed = true
	t.reusable = nil
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}

func (w *meshSmallWindow) nextGapCheck() time.Time {
	var due time.Time
	if w.count > 0 {
		due = w.checks[w.head].due
	}
	if w.finalCount > 0 {
		if d := w.final[w.finalHead].due; due.IsZero() || d.Before(due) {
			due = d
		}
	}
	return due
}

// Only a missing immediate predecessor needs the shorter confirmation
// path. A contiguous stream uses no timer, including on its last frame.
func (w *meshSmallWindow) singleWitness() bool {
	return w.high > 1 && w.checked < w.high-1 && w.seen[(w.high-1)%256] != w.high-1
}

func (w *meshSmallWindow) healed(c meshGapCheck) bool {
	// A previous partial recheck can leave earlier holes for the final pass.
	first := c.first
	if c.missing && c.original != 0 {
		first = c.original
	}
	if first == 0 || c.last-first >= 64 || w.seen[c.last%256] != c.last {
		return false
	}
	for n := first; n < c.last; n++ {
		if w.seen[n%256] != n {
			return false
		}
	}
	return true
}

func (t *meshGapTimer) start(mu *sync.Mutex, w *meshSmallWindow, l *overlayLink) {
	if t.closed {
		return
	}
	// Retire fully repaired ranges before a recheck wakes the process.
	// Preserve the original pacing for any partially recovered gap.
	for w.count > 0 && w.healed(w.checks[w.head]) {
		w.head = (w.head + 1) % len(w.checks)
		w.count--
	}
	for w.finalCount > 0 && w.healed(w.final[w.finalHead]) {
		w.finalHead = (w.finalHead + 1) % len(w.final)
		w.finalCount--
	}
	due := w.nextGapCheck()
	if w.singleWitness() {
		if t.witness != w.high {
			t.witness = w.high
			// Give reordering and a possible piggyback copy time to settle.
			t.confirm = time.Now().Add(min(25*time.Millisecond, meshRetryDelay(l)/2))
		}
		if due.IsZero() || t.confirm.Before(due) {
			due = t.confirm
		}
	}
	if due.IsZero() {
		if t.timer != nil && t.timer.Stop() {
			t.timer = nil
		}
		return
	}
	if t.timer != nil {
		// Move in either direction when the earliest outstanding gap changes.
		// If the callback is already waiting for receiveMu, let it rearm.
		if due.Equal(t.deadline) || !t.timer.Stop() {
			return
		}
	}
	t.deadline = due
	delay := max(6*time.Millisecond, time.Until(due)+5*time.Millisecond)
	if t.reusable != nil {
		t.timer = t.reusable
		t.timer.Reset(delay)
		return
	}
	t.timer = time.AfterFunc(delay, func() {
		mu.Lock()
		defer mu.Unlock()
		t.timer = nil
		if t.closed || l.conn.Context().Err() != nil {
			return
		}
		now := time.Now()
		if next := w.nextGapCheck(); !next.IsZero() && !now.Before(next) {
			w.feedbackAt(l, now)
		}
		if t.witness == w.high && w.singleWitness() && !now.Before(t.confirm) {
			w.feedbackThrough(l, now, w.high-1)
		}
		t.start(mu, w, l)
	})
	t.reusable = t.timer
}
