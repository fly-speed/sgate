// SPDX-License-Identifier: MIT
package tun

import (
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCadenceActivation(t *testing.T) {
	frame := make([]byte, 102)
	frame[10], frame[19] = 0x45, 17
	for _, idx := range []int{1, 11, 16, 17, 19} {
		var a tunCadence
		for i := 0; i < 24; i++ {
			a.observe(frame)
		}
		if !a.until.IsZero() {
			t.Fatal("single burst")
		}
		for i := 0; i < 24; i++ {
			a.observe(frame)
		}
		if a.until.IsZero() {
			t.Fatal("dense flow")
		}
		p := append([]byte(nil), frame...)
		p[idx] ^= 4
		a.observe(p)
		if !a.until.IsZero() {
			t.Fatal("did not reset", idx)
		}
	}
}

func TestCadenceSocket(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	f := os.NewFile(uintptr(pair[0]), "unregistered")
	defer f.Close()
	if err = unix.SetNonblock(pair[0], true); err != nil {
		t.Fatal(err)
	}
	dev := &NativeTun{tunFile: f, vnetHdr: true}
	dev.reader.init(f)
	if err = dev.EnableMeshCadence(); err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	a := dev.reader.cadence
	a.attempt = func(uintptr) { t.Fatal("extra owner probe before cadence activation") }
	b := make([]byte, 102)
	b[10], b[19] = 0x45, 17
	for i := 0; i < 48; i++ {
		b[38] = byte(i)
		if _, err := unix.Write(pair[1], b); err != nil {
			t.Fatal(err)
		}
		var got [102]byte
		if n, e := dev.reader.read(f, got[:]); n != len(b) || e != nil || got[38] != byte(i) {
			t.Fatal(n, e)
		}
	}
	a.attempt = nil
	// Drive a timed drain, then block in the ordinary sparse readiness path.
	result := make(chan error, 2)
	go func() { _, e := dev.reader.read(f, b); result <- e }()
	// Force the write direction into EAGAIN. Close must release both waiters.
	for {
		_, e := unix.Write(pair[0], make([]byte, 1024))
		if e == unix.EAGAIN {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	go func() { _, e := dev.WriteFrame(make([]byte, 1024)); result <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		a.idle.mu.Lock()
		idle := a.idle.file != nil
		a.idle.mu.Unlock()
		a.blocked.mu.Lock()
		blocked := a.blocked.file != nil
		a.blocked.mu.Unlock()
		if idle && blocked && time.Until(deadline) < 970*time.Millisecond {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not parked", idle, blocked)
		}
		time.Sleep(time.Millisecond)
	}
	dev.Close()
	for i := 0; i < 2; i++ {
		select {
		case e := <-result:
			if !errors.Is(e, os.ErrClosed) {
				t.Fatal(e)
			}
		case <-time.After(time.Second):
			t.Fatal("stuck")
		}
	}
	if _, _, e := a.idle.get(dev.reader.raw); !errors.Is(e, os.ErrClosed) {
		t.Fatal(e)
	}
}

func TestCadenceSparse(t *testing.T) {
	var a tunCadence
	now := time.Unix(100, 0)
	for i := 0; i < 8; i++ {
		a.sample(now)
		if !a.until.IsZero() {
			t.Fatal("sparse activation")
		}
		now = now.Add(62 * time.Millisecond)
	}
	a.sample(a.last.Add(32 * time.Millisecond))
	if a.until.IsZero() {
		t.Fatal("dense flow missed")
	}
	a.sample(a.last.Add(51 * time.Millisecond))
	if !a.until.IsZero() {
		t.Fatal("retained after rate drop")
	}
}

func TestCadenceBoundary(t *testing.T) {
	var a tunCadence
	now := time.Unix(123, 0)
	a.sample(now)
	a.sample(now.Add(44 * time.Millisecond))
	if !a.until.IsZero() {
		t.Fatal("activated too soon")
	}
	a.sample(now.Add(76 * time.Millisecond))
	a.active = true
	a.sample(now.Add(120 * time.Millisecond))
	if a.until.IsZero() {
		t.Fatal("churn during collection")
	}
	a.sample(now.Add(168 * time.Millisecond))
	if !a.until.IsZero() {
		t.Fatal("missed idle deadline")
	}
}

func TestMeshLocalCadence(t *testing.T) {
	a := new(tunCadence)
	dev := &NativeTun{}
	dev.reader.cadence = a
	start := time.Unix(200, 0)
	check := func(at time.Time, ms int) {
		t.Helper()
		if got := a.interval(at); got != time.Duration(ms)*time.Millisecond {
			t.Fatalf("at %s interval %v want %d ms", at.Sub(start), got, ms)
		}
	}
	check(start, 12)
	dev.MeshBatchHint(start, true)
	check(start, 18)
	check(start.Add(-time.Millisecond), 12)
	check(start.Add(50*time.Millisecond), 12)
	dev.MeshBatchHint(start, false)
	dev.MeshBatchHint(start.Add(995*time.Millisecond), true)
	check(start.Add(time.Second), 12)
	check(start.Add(1001*time.Millisecond), 18)
	if !a.until.IsZero() {
		t.Fatal("hint enabled timed reads on an idle device")
	}
}

func TestMeshModerateCadence(t *testing.T) {
	for _, tc := range []string{"local", "mixed", "relay-only", "relay", "future", "stale", "gap", "priority", "unrelated"} {
		t.Run(tc, func(t *testing.T) {
			a := new(tunCadence)
			dev := &NativeTun{}
			dev.reader.cadence = a
			now := time.Unix(444, 0)
			a.sample(now)
			for i := 1; i <= 3; i++ {
				now = now.Add(62 * time.Millisecond)
				switch tc {
				case "mixed":
					dev.MeshRelayHint(now)
					dev.MeshBatchHint(now, true)
				case "relay-only":
					dev.MeshRelayHint(now)
				case "relay":
					dev.MeshBatchHint(now, false)
					dev.MeshBatchHint(now, true)
				case "future":
					dev.MeshBatchHint(now.Add(time.Second), true)
				case "stale":
					dev.MeshBatchHint(now.Add(-80*time.Millisecond), true)
				case "unrelated":
				default:
					dev.MeshBatchHint(now, true)
				}
				if i == 3 && tc == "gap" {
					now = now.Add(20 * time.Millisecond)
				}
				if i == 3 && tc == "priority" {
					a.observe(nil)
				}
				a.sample(now)
				if got, want := !a.until.IsZero(), tc == "local" && i == 3; got != want {
					t.Fatalf("window %d active %t want %t", i, got, want)
				}
			}
			if tc == "local" {
				a.active = true
				dev.MeshBatchHint(now, false)
				a.sample(now.Add(62 * time.Millisecond))
				if a.moderate != 0 || a.interval(now) != 12*time.Millisecond {
					t.Fatal("ignored relay feedback")
				}
			}
		})
	}
}

// A nonblocking drain normally ends in EAGAIN. Waiting for readiness
// before timed mode starts must not clear prior sampling intervals.
func TestCadenceReadinessPreservesSamples(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	f := os.NewFile(uintptr(pair[0]), "unregistered")
	defer f.Close()
	if err = unix.SetNonblock(pair[0], true); err != nil {
		t.Fatal(err)
	}
	dev := &NativeTun{tunFile: f, vnetHdr: true}
	dev.reader.init(f)
	if err = dev.EnableMeshCadence(); err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	a := dev.reader.cadence
	a.moderate, a.drained = 2, true
	var frame [102]byte
	frame[10], frame[19] = 0x45, 17
	if _, err = unix.Write(pair[1], frame[:]); err != nil {
		t.Fatal(err)
	}
	var buf [102]byte
	if n, e := dev.reader.read(f, buf[:]); n != len(frame) || e != nil {
		t.Fatal(n, e)
	}
	if a.moderate != 2 {
		t.Fatal("readiness reset sampling history")
	}
}

func TestCadenceMixedRelay(t *testing.T) {
	a := &tunCadence{active: true, countReady: 10}
	d := new(NativeTun)
	d.reader.cadence = a
	now := time.Now()
	d.MeshRelayHint(now)
	d.MeshBatchHint(now, true)
	for _, tc := range []struct{ count, ms int }{{10, 12}, {16, 15}, {21, 15}, {22, 12}, {16, 12}, {10, 15}} {
		a.countReady = tc.count
		if wait := a.interval(now); wait != time.Duration(tc.ms)*time.Millisecond {
			t.Fatalf("count %d: %v", tc.count, wait)
		}
	}
	d.MeshBatchHint(now, false)
	d.MeshRelayHint(now)
	if a.interval(now) != 12*time.Millisecond || a.spare != 0 {
		t.Fatal("pressure ignored")
	}
}

func TestCadenceMixedCapacity(t *testing.T) {
	a := &tunCadence{active: true, countReady: 10}
	now := time.Unix(555, 0)
	a.sample(now)
	advance := func(dt time.Duration) time.Duration {
		now = now.Add(dt)
		a.localBatch.Store(now.UnixNano())
		a.relayBatch.Store(now.UnixNano())
		a.sample(now)
		return a.interval(now)
	}
	if advance(32*time.Millisecond) != 12*time.Millisecond {
		t.Fatal("extended without two drains")
	}
	if d := advance(32 * time.Millisecond); d != 18*time.Millisecond {
		t.Fatal(d)
	}
	if d := advance(20 * time.Millisecond); d != 16500*time.Microsecond {
		t.Fatal("ignored rate increase", d)
	}
	if d := advance(24 * time.Millisecond); d != 17375*time.Microsecond {
		t.Fatal("reacted too quickly", d)
	}
	a.shortBatch.Store(now.UnixNano())
	if d := advance(32 * time.Millisecond); d != 12*time.Millisecond {
		t.Fatal("pressure", d)
	}
	a.observe(nil)
	if a.period != 0 {
		t.Fatal("stale capacity")
	}
}

func TestCadenceRelayRecovery(t *testing.T) {
	a := &tunCadence{active: true, countReady: 14, period: 26 * time.Millisecond}
	base := time.Unix(123, 0)
	a.shortBatch.Store(base.UnixNano())
	for _, tc := range []struct{ ms, want int }{{100, 12}, {120, 12}, {121, 12}, {140, 18}, {141, 12}} {
		now := base.Add(time.Duration(tc.ms) * time.Millisecond)
		a.localBatch.Store(now.UnixNano())
		a.relayBatch.Store(now.UnixNano())
		if tc.ms == 141 {
			a.shortBatch.Store(now.UnixNano())
		}
		if got := a.interval(now); got != time.Duration(tc.want)*time.Millisecond {
			t.Fatalf("at %dms got %v", tc.ms, got)
		}
	}
}
