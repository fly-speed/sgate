// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package netctx

import (
	"context"
	"sync"
	"time"
)

// packetCancellation registers once for consecutive operations sharing a
// cancellation channel (the DTLS reader uses one context for its lifetime).
// AfterFunc starts a goroutine only on cancellation, never for normal I/O.
// The outer direction lock serializes begin/finish. mu also joins deadline
// updates with the cancellation callback, so an old operation cannot poison
// the next operation's socket deadline.
type packetCancellation struct {
	mu                  sync.Mutex
	deadline            func(time.Time) error
	done                <-chan struct{}
	generation          uint64
	stop                func() bool
	active, interrupted bool
	deadlineErr         error
}

func (c *packetCancellation) begin(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.done != ctx.Done() {
		if c.stop != nil {
			c.stop()
		}
		c.generation++
		generation := c.generation
		c.done = ctx.Done()
		c.stop = nil
		if c.done != nil {
			c.stop = context.AfterFunc(ctx, func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.generation == generation && c.active {
					c.interrupted = true
					c.deadlineErr = c.deadline(veryOld)
				}
			})
		}
	}
	c.active = true
	c.interrupted = false
	c.deadlineErr = nil
	return nil
}

func (c *packetCancellation) finish(ctx context.Context, n int, err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = false
	if c.interrupted {
		if resetErr := c.deadline(time.Time{}); c.deadlineErr == nil {
			c.deadlineErr = resetErr
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil && n == 0 {
		err = ctxErr
	}
	if err == nil {
		err = c.deadlineErr
	}
	return err
}

func (c *packetCancellation) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	if c.stop != nil {
		c.stop()
		c.stop = nil
	}
	c.done = nil
}
