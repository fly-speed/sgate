package utils

import (
	"testing"
	"time"
)

func TestSGateTimerRearmAfterDisarm(t *testing.T) {
	timer := NewTimer()
	defer timer.Stop()
	timer.Reset(time.Now().Add(time.Hour))
	timer.Reset(time.Time{})
	timer.Reset(time.Now().Add(-time.Second))
	select {
	case <-timer.Chan():
		timer.SetRead()
	case <-time.After(time.Second):
		t.Fatal("disarmed timer lost the new deadline")
	}
}

func TestSGateTimerReplaceUnread(t *testing.T) {
	timer := NewTimer()
	defer timer.Stop()
	for i := 0; i < 100; i++ {
		timer.Reset(time.Now().Add(-time.Second))
		timer.Reset(time.Now().Add(time.Hour))
		select {
		case <-timer.Chan():
			t.Fatal("stale tick after deadline replacement")
		default:
		}
	}
}

func BenchmarkSGateTimerActiveReset(b *testing.B) {
	timer := NewTimer()
	defer timer.Stop()
	d := time.Now().Add(time.Hour)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		timer.Reset(d.Add(time.Duration(i)))
	}
}
