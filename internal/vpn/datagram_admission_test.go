package vpn

import (
	"context"
	"testing"
	"time"
)

func TestDatagramAdmissionTracksSpareCongestionWindow(t *testing.T) {
	f := newDatagramFlow()
	for _, tt := range []struct{ window, inflight, want int64 }{{0, 0, 4}, {4000, 5000, 4}, {4000, 0, 4}, {100000, 95000, 4}, {100000, 0, 16}, {100000, 90000, 9}} {
		f.cwnd.Store(tt.window)
		f.inflight.Store(tt.inflight)
		if got := f.admissionLimit(); got != tt.want {
			t.Fatalf("window %d inflight %d: %d, want %d", tt.window, tt.inflight, got, tt.want)
		}
	}
	f.cwnd.Store(100000)
	f.inflight.Store(0)
	f.queued.Store(16)
	p := &peer{flow: f}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	stats := &Stats{}
	go func() { done <- p.waitForAdmission(ctx, stats) }()
	// A send completion opens the budget and wakes the existing waiter.
	f.sent.Add(1)
	f.signal()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.queued.Store(100)
	f.inflight.Store(100000)
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if err := p.waitForAdmission(stopped, stats); err != context.Canceled {
		t.Fatalf("cancel: %v", err)
	}
}
