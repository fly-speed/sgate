// SPDX-License-Identifier: MIT
package tun

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The owner is nonblocking and was wrapped before O_NONBLOCK was set,
// so Go doesn't also wake for every TUN arrival during a timed drain.
// Only a descriptor actually waiting for readiness belongs in netpoll.
// Duplicates share file flags. Never use File.Fd or change those flags.
type tunWaiter struct {
	mu     sync.Mutex
	file   *os.File
	raw    syscall.RawConn
	closed bool
}

func (w *tunWaiter) get(owner syscall.RawConn) (*os.File, syscall.RawConn, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, nil, os.ErrClosed
	}
	if w.file == nil {
		var dup int
		var err error
		if e := owner.Control(func(fd uintptr) { dup, err = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0) }); e != nil {
			return nil, nil, e
		}
		if err != nil {
			return nil, nil, err
		}
		f := os.NewFile(uintptr(dup), "sgate-tun-ready")
		raw, e := f.SyscallConn()
		if e != nil {
			f.Close()
			return nil, nil, e
		}
		w.file, w.raw = f, raw
	}
	return w.file, w.raw, nil
}
func (w *tunWaiter) result(err error) error {
	if err != nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.closed {
			return os.ErrClosed
		}
	}
	return err
}

func (w *tunWaiter) release(final bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = w.closed || final
	if w.file != nil {
		w.file.Close()
		w.file = nil
		w.raw = nil
	}
}

// Keep one ordinary UDP sampling group together even when it spans two
// caller reads. The caller can still consume at most its own slice length.
const meshDrainLimit = 24
const meshDrainTarget = meshDrainLimit - 3

type tunCadence struct {
	moderate   int
	period     time.Duration
	relayBatch atomic.Int64
	spare      int
	// Exclusive reader state for the cached RawConn callback.
	drainReady             func(uintptr)
	buffers                [][]byte
	sizes                  []int
	countReady             int
	lastDrain              atomic.Int64
	localBatch, shortBatch atomic.Int64
	pending                int
	drained                bool
	idle, blocked          tunWaiter
	last, until            time.Time
	count                  int
	active, again          bool
	attempt                func(uintptr)
}

// Called by the single reader on virtio frames only. Confirm sustained
// small UDP groups. Reset on TCP, fragments, GSO or priority traffic.
func (a *tunCadence) observe(p []byte) bool {
	if !ordinaryUDP(p) {
		a.moderate = 0
		a.period = 0
		a.last, a.until, a.count = time.Time{}, time.Time{}, 0
		return false
	}
	a.count++
	if a.count == 24 {
		a.sample(time.Now())
	}
	return true
}

// Observe a longer interval before detaching readiness. Opportunistic
// microbursts on an otherwise quiet device shouldn't cause fd churn.
func (a *tunCadence) sample(now time.Time) {
	elapsed := now.Sub(a.last)
	// Estimate room for the next drain from consecutive 24-frame
	// samples. Use the faster interval when load increases.
	if elapsed >= 20*time.Millisecond && elapsed <= 42*time.Millisecond && !a.last.IsZero() {
		if a.period == 0 || elapsed < a.period {
			a.period = elapsed
		} else {
			a.period += (elapsed - a.period) / 4
		}
	} else {
		a.period = 0
	}
	// On a sustained local path, replace multiple per-link batching
	// timers with one TUN wait. Require three measured intervals and
	// recent positive feedback. Never promote an unrelated UDP stream
	// on packet rate alone. Keep dense activation independent.
	stamp := now.UnixNano()
	age := stamp - a.localBatch.Load()
	if !a.last.IsZero() && elapsed > 42*time.Millisecond && elapsed <= 78*time.Millisecond && age >= 0 && age < int64(80*time.Millisecond) && stamp-max(a.shortBatch.Load(), a.relayBatch.Load()) > int64(time.Second) {
		a.moderate = min(3, a.moderate+1)
	} else {
		a.moderate = 0
	}
	if a.moderate == 3 {
		a.until = now.Add(86 * time.Millisecond)
	} else if !a.last.IsZero() && elapsed >= 0 && (elapsed <= 42*time.Millisecond || a.active && now.Before(a.until)) {
		a.until = now.Add(48 * time.Millisecond)
	} else {
		a.until = time.Time{}
	}
	a.last, a.count = now, 0
}

// MeshBatchHint is advisory. A busy relay or recovering route suppresses
// longer reads across all paths sharing this TUN, even if another writer
// simultaneously reports a healthy local batch.
func (t *NativeTun) MeshBatchHint(now time.Time, local bool) {
	a := t.reader.cadence
	if a == nil {
		return
	}
	if local {
		a.localBatch.Store(now.UnixNano())
	} else {
		a.shortBatch.Store(now.UnixNano())
	}
}

// A healthy mixed relay can absorb a little more local traffic but
// must still suppress the long local-only interval and moderate activation.
func (t *NativeTun) MeshRelayHint(now time.Time) {
	if a := t.reader.cadence; a != nil {
		a.relayBatch.Store(now.UnixNano())
	}
}

func (a *tunCadence) interval(now time.Time) time.Duration {
	stamp := now.UnixNano()
	age := stamp - a.localBatch.Load()
	if age >= 0 && age < int64(50*time.Millisecond) && stamp-max(a.shortBatch.Load(), a.relayBatch.Load()) > int64(time.Second) {
		return 18 * time.Millisecond
	}
	// Only the TUN reader owns spare. Require two short, completed
	// drains; leave headroom before the 24-frame limit and reset on pressure.
	relayAge := stamp - a.relayBatch.Load()
	if a.active && age >= 0 && age < int64(50*time.Millisecond) && relayAge >= 0 && relayAge < int64(50*time.Millisecond) &&
		stamp-a.shortBatch.Load() > int64(120*time.Millisecond) && a.countReady >= 4 && a.countReady <= meshDrainTarget {
		if a.countReady <= 16 {
			a.spare = min(2, a.spare+1)
		}
		if a.spare == 2 {
			// Leave three frames free and allow one millisecond for wakeup.
			// Under sustained mixed load a local drain can then join
			// the upstream 18ms collection instead of drifting past it.
			return min(18*time.Millisecond, max(15*time.Millisecond, a.period*meshDrainTarget/24-time.Millisecond))
		}
	} else {
		a.spare = 0
	}
	return 12 * time.Millisecond
}

func (a *tunCadence) read(r *pollReader) error {
	if a.attempt == nil {
		a.attempt = func(fd uintptr) { a.again = !r.tryRead(fd) }
	}
	// A bounded drain already observed EAGAIN. When no timed drain
	// is armed, RawConn.Read itself tries a read before parking, so
	// probing the owner first would also duplicate that syscall.
	if a.drained || (!a.active && a.until.IsZero()) {
		a.drained = false
		a.again = true
	} else if err := r.raw.Control(a.attempt); err != nil {
		return err
	}
	if a.again && !a.until.IsZero() && time.Now().Before(a.until) {
		if !a.active {
			a.idle.release(false)
			a.active = true
		}
		time.Sleep(a.interval(time.Now()))
		a.lastDrain.Store(time.Now().UnixNano())
		if err := r.raw.Control(a.attempt); err != nil {
			return err
		}
	}
	if a.again {
		// An empty read is normal between samples while still using
		// readiness. Only an actual timed wait that found no packet
		// invalidates the accumulated cadence evidence.
		if a.active {
			a.period = 0
			a.moderate = 0
		}
		a.active = false
		a.spare = 0
		a.until = time.Time{}
		_, raw, err := a.idle.get(r.raw)
		if err != nil {
			return err
		}
		// Retry before parking, covering arrivals during the handoff.
		if err = raw.Read(r.callback); err != nil {
			return a.idle.result(err)
		}
	}
	a.observe(r.buf[:r.n])
	return nil
}

// EnableMeshCadence is called before publishing this device, with a
// dedicated unregistered nonblocking descriptor and a virtio header.
func (t *NativeTun) EnableMeshCadence() error {
	if t.reader.raw == nil || !t.vnetHdr {
		return errors.New("mesh cadence requires nonblocking virtio TUN")
	}
	a := new(tunCadence)
	if _, _, err := a.idle.get(t.reader.raw); err != nil {
		return err
	}
	t.reader.cadence = a
	return nil
}

// A write that encounters backpressure permanently retains a pollable
// duplicate until Close. Never repeat an accepted packet prefix.
func (t *NativeTun) WriteFrame(p []byte) (int, error) {
	n, err := t.tunFile.Write(p)
	if n != 0 || t.reader.cadence == nil || !errors.Is(err, unix.EAGAIN) {
		return n, err
	}
	f, _, err := t.reader.cadence.blocked.get(t.reader.raw)
	if err != nil {
		return 0, err
	}
	n, err = f.Write(p)
	return n, t.reader.cadence.blocked.result(err)
}

func (t *NativeTun) WaitWrite(fn func(uintptr) bool) error {
	if t.reader.cadence == nil {
		return os.ErrInvalid
	}
	_, raw, err := t.reader.cadence.blocked.get(t.reader.raw)
	if err != nil {
		return err
	}
	return t.reader.cadence.blocked.result(raw.Write(fn))
}

// MeshReadBatched reports recent collection, not an ongoing read.
func (t *NativeTun) MeshReadBatched(now time.Time) bool {
	a := t.reader.cadence
	if a == nil {
		return false
	}
	last := a.lastDrain.Load()
	age := now.UnixNano() - last
	return last != 0 && age >= 0 && age < int64(8*time.Millisecond)
}

// Only drain already queued, plain IPv4 UDP frames. The next GSO frame
// needs all split buffers, so preserve it verbatim for the next read.
func ordinaryUDP(p []byte) bool {
	return len(p) >= 38 && len(p) < 280 && p[1] == 0 && p[10] == 0x45 && p[19] == 17 && p[11]&0xfc == 0 && p[16]&0x3f == 0 && p[17] == 0
}

func (a *tunCadence) drain(r *pollReader, scratch []byte, bufs [][]byte, sizes []int, first []byte) (int, error) {
	if a.drainReady == nil {
		a.drainReady = func(fd uintptr) { a.readReady(r, fd) }
	}
	sizes[0] = copy(bufs[0], first)
	a.countReady, a.buffers, a.sizes = 1, bufs, sizes
	r.buf = scratch
	err := r.raw.Control(a.drainReady)
	r.buf, a.buffers, a.sizes = nil, nil, nil
	if err != nil {
		return a.countReady, err
	}
	return a.countReady, r.err
}

func (a *tunCadence) readReady(r *pollReader, fd uintptr) {
	for a.countReady < min(meshDrainLimit, len(a.buffers), len(a.sizes)) {
		if !r.tryRead(fd) {
			a.drained = true
			return
		}
		if r.err != nil {
			return
		}
		frame := r.buf[:r.n]
		if !a.observe(frame) {
			a.pending = r.n
			return
		}
		n := a.countReady
		_, r.err = handleVirtioRead(frame, a.buffers[n:], a.sizes[n:], 0, nil)
		if r.err != nil {
			return
		}
		a.countReady++
	}
}
