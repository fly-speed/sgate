package utils

import (
	"math"
	"time"
)

// A Timer wrapper that behaves correctly when resetting
type Timer struct {
	t        *time.Timer
	read     bool
	deadline time.Time
}

// NewTimer creates a new timer that is not set
func NewTimer() *Timer {
	return &Timer{t: time.NewTimer(time.Duration(math.MaxInt64))}
}

// Chan returns the channel of the wrapped timer
func (t *Timer) Chan() <-chan time.Time {
	return t.t.C
}

// Reset the timer, no matter whether the value was read or not
func (t *Timer) Reset(deadline time.Time) {
	if deadline.Equal(t.deadline) && !t.read {
		// No need to reset the timer
		return
	}

	if deadline.IsZero() {
		t.StopAndDrain()
		return
	}

	// Synchronous Go timers discard stale ticks on Reset. Only the
	// legacy buffered mode needs a stop and drain before each change.
	if cap(t.t.C) != 0 && !t.t.Stop() && !t.read {
		<-t.t.C
	}
	t.t.Reset(time.Until(deadline))
	t.read = false
	t.deadline = deadline
}

// SetRead should be called after the value from the chan was read
func (t *Timer) SetRead() {
	t.read = true
}

func (t *Timer) Deadline() time.Time {
	return t.deadline
}

// Stop stops the timer
func (t *Timer) Stop() {
	t.t.Stop()
}

// StopAndDrain disarms a running timer before reuse by its sole reader.
// Drain expired, unread ticks also when using buffered timer channels.
func (t *Timer) StopAndDrain() {
	if !t.t.Stop() && !t.read && cap(t.t.C) != 0 {
		<-t.t.C
	}
	t.read = true
	t.deadline = time.Time{}
}
