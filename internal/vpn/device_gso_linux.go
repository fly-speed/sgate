//go:build linux

package vpn

import (
	"io"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Reuse WireGuard's maintained GSO splitter/checksum implementation without
// adopting its protocol, keys, routing or userspace TCP stack.
type linuxGSODevice interface {
	Read([][]byte, []int, int) (int, error)
	Write([][]byte, int) (int, error)
	File() *os.File
	Close() error
	BatchSize() int
}
type linuxBorrowedTUN interface {
	ReadBorrowed([][]byte, []int) (int, []byte, error)
}

type linuxGSOTUN struct {
	writeFrame      func([]byte) (int, error)
	borrow          linuxBorrowedTUN
	native          linuxGSODevice
	writer          syscall.RawConn
	shortWriter     linuxShortWriter
	single          [1][]byte
	readMu, writeMu sync.Mutex
	buffers         [][]byte
	sizes           []int
	next, count     int
	pending         error
	writeBuffer     []byte
	groBuffers      [][]byte
}

func newLinuxGSOTUN(native linuxGSODevice) *linuxGSOTUN {
	count := native.BatchSize()
	buffers := make([][]byte, count)
	// A single GSO read can split into more packets than the application queue
	// can hold. Retain the tail and deliver bounded bursts without losing it.
	// Stagger segment starts across cache sets. The native splitter may
	// write an entire unsegmented IP packet, so retain full slot capacity.
	const stride = 65536 + 256
	arena := make([]byte, count*stride)
	for i := range buffers {
		buffers[i] = arena[i*stride : i*stride+65535 : i*stride+65535]
	}
	borrow, _ := native.(linuxBorrowedTUN)
	return &linuxGSOTUN{native: native, borrow: borrow, buffers: buffers, sizes: make([]int, count)}
}
func (d *linuxGSOTUN) Close() error { return d.native.Close() }

// Avoid restoring and validating caller storage that native.Read never uses.
func (*linuxGSOTUN) borrowsPacketBuffers() {}
func (d *linuxGSOTUN) ReadPackets(packets [][]byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	return d.readLocked(packets)
}
func (d *linuxGSOTUN) readLocked(packets [][]byte) (int, error) {
	if len(packets) == 0 {
		return 0, io.ErrShortBuffer
	}
	if d.next == d.count {
		if d.pending != nil {
			return 0, d.pending
		}
		var n int
		var err error
		if d.borrow != nil {
			var view []byte
			n, view, err = d.borrow.ReadBorrowed(d.buffers, d.sizes)
			if view != nil {
				if n != 1 || len(view) == 0 || len(view) != d.sizes[0] || len(view) > 65535 {
					return 0, io.ErrShortBuffer
				}
				packets[0] = view[:len(view):len(view)]
				d.pending = err
				return 1, nil
			}
		} else {
			n, err = d.native.Read(d.buffers, d.sizes, 0)
		}
		if n < 0 || n > len(d.buffers) {
			return 0, io.ErrShortBuffer
		}
		d.next, d.count, d.pending = 0, n, err
		if n == 0 {
			if err == nil {
				err = io.ErrNoProgress
			}
			return 0, err
		}
	}
	n := min(len(packets), d.count-d.next)
	// Keep TCP and large GSO bursts on the original 16-segment boundaries.
	// Only a fresh short UDP drain can benefit from the larger prefix.
	if n > reliableBatchPackets && len(packets) == meshReadSlots {
		size := d.sizes[0]
		if d.next != 0 || d.count > meshReadSlots || size < 0 || size > len(d.buffers[0]) || !meshSmallUDP(d.buffers[0][:size]) {
			n = reliableBatchPackets
		}
	}
	for i := 0; i < n; i++ {
		at := d.next + i
		if d.sizes[at] <= 0 || d.sizes[at] > len(d.buffers[at]) {
			return 0, io.ErrShortBuffer
		}
		packets[i] = d.buffers[at][:d.sizes[at]:d.sizes[at]]
	}
	d.next += n
	return n, nil
}
func (d *linuxGSOTUN) Read(p []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	packets := [1][]byte{p}
	n, err := d.readLocked(packets[:])
	if n == 0 {
		return 0, err
	}
	if len(packets[0]) > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, packets[0]), nil
}
func (d *linuxGSOTUN) Write(p []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.writeLocked(p)
}
func (d *linuxGSOTUN) writeNative(p []byte) (int, error) {
	if d.writeFrame != nil {
		return d.writeFrame(p)
	}
	return d.native.File().Write(p)
}
func (d *linuxGSOTUN) writeLocked(p []byte) (int, error) {
	if d.shortWriter.nonblock && meshSmallUDP(p) {
		// An isolated packet must not wait for a second datagram to use the
		// same poll-aware writer. Write returns bytes, WritePackets returns packets.
		d.single[0] = p
		n, err := d.writeShortLocked(d.single[:])
		d.single[0] = nil
		return n * len(p), err
	}
	// Incoming VPN records already have complete checksums. A zeroed 10-byte
	// virtio header requests ordinary delivery, without checksum/segment offload.
	const header = 10
	if cap(d.writeBuffer) < header+len(p) {
		d.writeBuffer = make([]byte, header+len(p))
	}
	data := d.writeBuffer[:header+len(p)]
	copy(data[header:], p)
	n, err := d.writeNative(data)
	if n < header {
		return 0, err
	}
	return n - header, err
}

func (d *linuxGSOTUN) WritePackets(packets [][]byte) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	if len(packets) == 1 {
		n, err := d.Write(packets[0])
		if err == nil && n != len(packets[0]) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return 0, err
		}
		return 1, nil
	}
	if len(packets) > reliableBatchPackets {
		return 0, io.ErrShortBuffer
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	const header = 10
	// Distinct short UDP flows cannot be combined by GRO. Avoid building
	// a second array of large buffers and probing TCP and UDP GRO tables.
	if distinctShortUDP(packets) {
		return d.writeShortLocked(packets)
	}
	if d.groBuffers == nil {
		d.groBuffers = make([][]byte, reliableBatchPackets)
		arena := make([]byte, reliableBatchPackets*(65535+header))
		for i := range d.groBuffers {
			d.groBuffers[i] = arena[i*(65535+header) : (i+1)*(65535+header) : (i+1)*(65535+header)]
		}
	}
	groups, ok := prepareTCPGRO(packets, d.groBuffers)
	if !ok {
		groups, ok = prepareInterleavedGRO(packets, d.groBuffers)
	}
	if ok {
		for _, group := range d.groBuffers[:groups] {
			n, err := d.writeNative(group)
			if err == nil && n != len(group) {
				err = io.ErrShortWrite
			}
			if err != nil {
				return 0, err
			}
		}
		return len(packets), nil
	}
	buffers := d.groBuffers[:len(packets)]
	for i, packet := range packets {
		if len(packet) == 0 || len(packet) > 65535 {
			return 0, io.ErrShortBuffer
		}
		buffers[i] = buffers[i][:header+len(packet)]
		clear(buffers[i][:header])
		copy(buffers[i][header:], packet)
	}
	// The maintained TUN implementation validates checksums and combines only
	// compatible flow segments. Caller buffers and policy decisions stay intact.
	n, err := d.native.Write(buffers, header)
	if err != nil {
		return 0, err
	} // Partial GRO delivery cannot be mapped to IP counts.
	if n == 0 {
		return 0, io.ErrNoProgress
	}
	return len(packets), nil
}

func distinctShortUDP(packets [][]byte) bool {
	// Different port fingerprints prove distinct flows. On collision
	// compare the original tuples, keeping GRO eligibility exact.
	var seen uint64
	for i, p := range packets {
		if !meshSmallUDP(p) {
			return false
		}
		// XOR collapses pairs of sequential source and destination ports
		// into a few buckets. An odd stride for paired flows spreads
		// them over all 64 bits. Collisions still use exact tuples.
		bit := uint64(1) << ((p[21] + 2*p[23]) & 63)
		if seen&bit == 0 {
			seen |= bit
			continue
		}
		key := [12]byte(p[12:24])
		for j := 0; j < i; j++ {
			if [12]byte(packets[j][12:24]) == key {
				return false
			}
		}

	}
	return true
}

// Hold the poll descriptor once per batch. TUN still needs a separate
// write for every IP packet. Resume at the first unwritten packet when
// the runtime poller wakes us after EAGAIN. Protected by writeMu.
type linuxShortWriter struct {
	waitWrite func(func(uintptr) bool) error
	try       func(uintptr)
	callback  func(uintptr) bool
	nonblock  bool
	scratch   [10 + repairLimit]byte
	packets   [][]byte
	done      int
	err       error
}

func (w *linuxShortWriter) write(raw syscall.RawConn, packets [][]byte) (int, error) {
	w.packets, w.done, w.err = packets, 0, nil
	if w.callback == nil {
		w.callback = w.drain
	}
	var err error
	if w.waitWrite == nil {
		err = raw.Write(w.callback)
	} else {
		if w.try == nil {
			w.try = w.tryDrain
		}
		err = raw.Control(w.try)
		if err == nil && w.err == nil && w.done < len(packets) {
			err = w.waitWrite(w.callback)
		}
	}
	w.packets = nil
	if w.err != nil {
		return w.done, w.err
	}
	return w.done, err
}
func (w *linuxShortWriter) drain(fd uintptr) bool {
	for w.done < len(w.packets) {
		p := w.packets[w.done]
		copy(w.scratch[10:], p)
		var n int
		var err error
		if w.nonblock {
			// A single short packet per nonblocking TUN write. EAGAIN returns
			// control to RawConn.Write so readiness and close remain interruptible.
			count, _, errno := unix.RawSyscall(unix.SYS_WRITE, fd, uintptr(unsafe.Pointer(&w.scratch[0])), uintptr(10+len(p)))
			n = int(count)
			if errno != 0 {
				err = errno
			}
		} else {
			n, err = unix.Write(int(fd), w.scratch[:10+len(p)])
		}
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			return false
		}
		if err != nil {
			w.err = err
			return true
		}
		if n != 10+len(p) {
			w.err = io.ErrShortWrite
			return true
		}
		w.done++
	}
	return true
}

func (d *linuxGSOTUN) writeShortLocked(packets [][]byte) (int, error) {
	if d.writer == nil {
		w, err := d.native.File().SyscallConn()
		if err != nil {
			return 0, err
		}
		d.writer = w
	}
	return d.shortWriter.write(d.writer, packets)
}

// A warm Linux TUN can accept small host packets directly from the mesh
// reader. Control pins the descriptor but never waits for writability.
func (d *linuxGSOTUN) tryMeshHost(packets [][]byte) int {
	if !d.writeMu.TryLock() {
		return 0
	}
	defer d.writeMu.Unlock()
	w := &d.shortWriter
	if d.writer == nil || !w.nonblock {
		return 0
	}
	w.packets, w.done, w.err = packets, 0, nil
	if w.try == nil {
		w.try = w.tryDrain
	}
	_ = d.writer.Control(w.try)
	w.packets = nil
	return w.done
}
func (w *linuxShortWriter) tryDrain(fd uintptr) { w.drain(fd) }
