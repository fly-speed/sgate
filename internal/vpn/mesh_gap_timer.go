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
	timer            *time.Timer // armed or callback waiting for receiveMu
	reusable         *time.Timer // bound to this link and receive window
	closed           bool
	deadline         time.Time
	wake             time.Time
	fastConfirm      bool
	witness          uint64
	confirm          time.Time
	recoveredThrough uint64
	recoveredUntil   time.Time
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

// A second isolated hole with an outstanding, recently requested
// predecessor is more likely part of the same burst. Keep a reorder
// grace period and use the existing timer. Never speculate past high.
func (w *meshSmallWindow) confirmDelay(l *overlayLink, now time.Time) time.Duration {
	delay := min(25*time.Millisecond, meshRetryDelay(l)/2)
	if w.count == 0 || w.count >= len(w.checks) || w.high < 4 || w.checked > w.high-2 || w.high-w.checked > 6 {
		return delay
	}
	// Checks are ordered by retry deadline, not sequence. A distant
	// unresolved hole must not hide a second burst before a route change.
	for i := 0; i < w.count; i++ {
		c := w.checks[(w.head+i)%len(w.checks)]
		if c.original == 0 || c.original != c.last || c.first != c.last || c.missing ||
			w.high <= c.last || w.high-c.last > 6 || !now.Before(c.due) || w.seen[c.last%256] == c.last {
			continue
		}
		for seq := w.checked + 1; seq < w.high-1; seq++ {
			if w.seen[seq%256] != seq {
				return delay
			}
		}
		l.meshQUIC.gapShortConfirm.Add(1)
		return min(delay, 6*time.Millisecond)
	}
	return delay
}

func (t *meshGapTimer) start(mu *sync.Mutex, w *meshSmallWindow, l *overlayLink) {
	if t.closed {
		return
	}
	// Retire fully repaired ranges before a recheck wakes the process.
	// Preserve the original pacing for any partially recovered gap.
	for w.count > 0 && w.healed(w.checks[w.head]) {
		// One follow-up gap just after completing a burst may otherwise
		// wait an entire batch period on a path about to go silent. Only
		// remember fully recovered multi-frame holes. Never treat a partial
		// range or a repeated singleton as evidence of another burst.
		c := w.checks[w.head]
		if c.original != 0 && c.last > c.original && c.first == c.original && !c.missing && !c.due.IsZero() {
			// The frame immediately after this gap is its first witness.
			// The same QUIC read may already include a newer, isolated
			// hole. Anchor the six-frame limit to the original witness
			// so the feedback decision does not depend on read batching.
			t.recoveredThrough = c.last + 1
			t.recoveredUntil = time.Now().Add(min(100*time.Millisecond, meshRetryDelay(l)))
		}
		w.head = (w.head + 1) % len(w.checks)
		w.count--
	}
	for w.finalCount > 0 && w.healed(w.final[w.finalHead]) {
		w.finalHead = (w.finalHead + 1) % len(w.final)
		w.finalCount--
	}
	due := w.nextGapCheck()
	// A second hole during recovery is a stronger loss signal than a
	// single reordered frame. Only accelerate the next isolated gap while
	// a multi-frame request is still unresolved. Check after the entire
	// QUIC read so a later frame in the same batch can heal it first.
	if w.singleWitness() && w.count > 0 && w.count < len(w.checks) {
		// A singleton can have an earlier retry deadline than a more
		// recent burst. Only look past the head for nearby intact holes.
		now := time.Now()
		for i := 0; i < w.count; i++ {
			c := w.checks[(w.head+i)%len(w.checks)]
			if c.last <= c.first || c.last >= w.high-1 || !now.Before(c.due) {
				continue
			}
			if i > 0 && (w.high-c.last > 6 || c.missing || c.original != c.first || len(l.probes) == cap(l.probes)) {
				continue
			}
			if w.allMissing(c.meshGap) {
				w.feedbackThrough(l, now, w.high-1)
				due = w.nextGapCheck()
				break
			}
		}
	}
	// Deadline order can hide a repaired burst behind one older singleton.
	// Retire only a completely healed original range, leaving the singleton
	// and its retry deadline intact. Do this only for a witnessed follow-up.
	if w.count == 2 && w.singleWitness() && w.high-w.checked == 2 {
		next := (w.head + 1) % len(w.checks)
		old, burst := w.checks[w.head], w.checks[next]
		if old.original != 0 && old.original == old.last && !old.missing &&
			old.last < burst.first && burst.first == burst.original && !burst.missing &&
			burst.last > burst.first && burst.last < w.high-1 && w.high-burst.last <= 7 &&
			w.healed(burst) && !w.healed(old) && time.Now().Before(old.due) && len(l.probes) < cap(l.probes) {
			w.count-- // remove the second (last) check before inserting its successor
			t.recoveredThrough = 0
			l.meshQUIC.followupGap.Add(1)
			w.feedbackThrough(l, time.Now(), w.high-1)
			due = w.nextGapCheck()
		}
	}
	if w.singleWitness() && w.count == 0 && t.recoveredThrough != 0 && w.high > t.recoveredThrough {
		now := time.Now()
		if w.high-t.recoveredThrough <= 6 && now.Before(t.recoveredUntil) && w.checked+2 == w.high {
			l.meshQUIC.followupGap.Add(1)
			w.feedbackThrough(l, now, w.high-1)
			due = w.nextGapCheck()
		}
		t.recoveredThrough = 0
	}
	if w.singleWitness() {
		if t.witness != w.high {
			t.witness = w.high
			// Give reordering and a possible piggyback copy time to settle.
			now := time.Now()
			wait := w.confirmDelay(l, now)
			t.fastConfirm = wait == 6*time.Millisecond
			t.confirm = now.Add(wait)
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
	// Retry timers normally include a coalescing allowance. A second
	// nearby hole already waited for reordering. Do not add another 5 ms
	// or let a slightly earlier retry hide this confirmation. One callback
	// can service both, and feedback still checks the original deadlines.
	wake := due.Add(5 * time.Millisecond)
	if t.fastConfirm && t.witness == w.high && w.singleWitness() && t.confirm.Before(wake) {
		wake = t.confirm
	}
	if t.timer != nil {
		// Move in either direction when the earliest outstanding gap changes.
		// If the callback is already waiting for receiveMu, let it rearm.
		if wake.Equal(t.wake) {
			t.deadline = due
			return
		}
		if !t.timer.Stop() {
			return
		}
	}
	t.deadline = due
	t.wake = wake
	delay := max(6*time.Millisecond, time.Until(wake))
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
		w.silentFeedback(l, now)
		if t.witness == w.high && w.singleWitness() && !now.Before(t.confirm) {
			w.feedbackThrough(l, now, w.high-1)
		}
		t.start(mu, w, l)
	})
	t.reusable = t.timer
}

// A quiet retiring path has no incoming traffic to drive retries. Share
// one callback between overdue checks, never pulling a deadline forward.
// Only expand the budget for four isolated, already due singleton holes
// with an empty feedback channel. A normal range can cost 64 frames.
func (w *meshSmallWindow) silentFeedback(l *overlayLink, now time.Time) {
	if due := w.nextGapCheck(); due.IsZero() || now.Before(due) {
		return
	}
	// feedbackAt can consume one check from each queue. Never run a
	// second pass when both were due, even if one was already healed.
	retryDue := w.count > 0 && !w.checks[w.head].due.After(now)
	finalDue := w.finalCount > 0 && !w.final[w.finalHead].due.After(now)
	budget := w.silentBudget(l, now, retryDue, finalDue)
	for i := 0; i < budget; i++ {
		w.feedbackAt(l, now)
		if i+1 == budget || w.high < 2 || w.checked < w.high-2 || w.singleWitness() || cap(l.probes)-len(l.probes) < 4 {
			return
		}
		if next := w.nextGapCheck(); next.IsZero() || next.After(now) {
			return
		}
	}
}

func (w *meshSmallWindow) silentBudget(l *overlayLink, now time.Time, retryDue, finalDue bool) int {
	if retryDue && finalDue {
		return 1 // feedbackAt services both queues
	}
	if len(l.probes) != 0 || cap(l.probes) < meshGapSlots+8 || w.high < 2 || w.checked < w.high-2 || w.singleWitness() {
		return 2
	}
	checks, head, count := w.checks[:], w.head, w.count
	if finalDue {
		checks, head, count = w.final[:], w.finalHead, w.finalCount
	}
	if count < 4 {
		return 2
	}
	for i := 0; i < 4; i++ {
		c := checks[(head+i)%len(checks)]
		if c.first != c.last || c.due.After(now) || !c.drainDue.IsZero() || c.missing || w.seen[c.first%256] == c.first {
			return 2
		}
	}
	return 4
}

// The authenticated end marker can arrive after the last real frame.
// If it confirms a pending single witness, use it instead of waiting for
// the reorder timer. A marker alone never advances the data high-water mark.
func (t *meshGapTimer) observeTail(w *meshSmallWindow, l *overlayLink, seq uint64, now time.Time) bool {
	if seq >= w.high && w.high == t.witness && w.high > w.witnessed && seq != ^uint64(0) && !t.confirm.IsZero() && w.singleWitness() && w.count < len(w.checks) && w.high-w.checked <= 64 {
		if seq > w.high {
			// A switch can strand one interior hole AND a lost suffix.
			// Confirm the predecessor before tracking the suffix, only if
			// every earlier sequence is accounted for and both requests
			// fit. Otherwise preserve the ordinary tail/confirmation order.
			slots := 2
			if seq-w.high > 64 {
				slots++
			}
			if seq-w.high > 128 || w.count+slots > len(w.checks) || cap(l.probes)-len(l.probes) < slots {
				return w.tailGap(l, seq, now)
			}
			for i := w.checked + 1; i < w.high-1; i++ {
				if w.seen[i%256] != i {
					return w.tailGap(l, seq, now)
				}
			}
			w.feedbackThrough(l, now, w.high-1)
			l.meshQUIC.confirmedTail.Add(1)
			return w.tailGap(l, seq, now)
		}
		w.feedbackThrough(l, now, w.high-1)
		w.witnessed = seq
		l.meshQUIC.confirmedTail.Add(1)
		return true
	}
	return w.tailGap(l, seq, now)
}
