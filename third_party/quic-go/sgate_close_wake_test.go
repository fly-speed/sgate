package quic

import (
	"testing"
	"time"
)

func TestSgateCloseWake(t *testing.T) {
	for i := 0; i < 256; i++ {
		c := &Conn{sendingScheduled: make(chan struct{}, 1)}
		if i%2 == 0 {
			c.scheduleSending()
		}
		first := new(closeError)
		done := make(chan struct{})
		go func() { c.setCloseError(first); c.setCloseError(new(closeError)); close(done) }()
		select {
		case <-c.sendingScheduled:
		case <-time.After(time.Second):
			t.Fatal("lost close wake")
		}
		seen := c.closeErr.Load()
		<-done
		if seen == nil && len(c.sendingScheduled) == 0 {
			t.Fatal("close missed an earlier drain")
		}
		if c.closeErr.Load() != first {
			t.Fatal("close replaced")
		}
	}
}
