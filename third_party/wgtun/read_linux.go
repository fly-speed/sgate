package tun

import (
	"io"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only used with an exclusively owned nonblocking TUN. The runtime poller
// handles readiness and descriptor lifetime. Never wait for data inside
// RawSyscall. readOpMu protects this callback's state.
type pollReader struct {
	cadence  *tunCadence
	raw      syscall.RawConn
	callback func(uintptr) bool
	buf      []byte
	n        int
	err      error
}

func (r *pollReader) init(f *os.File) {
	raw, err := f.SyscallConn()
	if err != nil {
		return
	}
	var nonblock bool
	if err = raw.Control(func(fd uintptr) {
		flags, e := unix.FcntlInt(fd, unix.F_GETFL, 0)
		nonblock = e == nil && flags&unix.O_NONBLOCK != 0
	}); err == nil && nonblock {
		r.raw = raw
		r.callback = r.tryRead
	}
}

func (r *pollReader) read(f *os.File, p []byte) (int, error) {
	if r.raw == nil || len(p) == 0 {
		return f.Read(p)
	}
	r.buf, r.n, r.err = p, 0, nil
	var err error
	if r.cadence != nil {
		err = r.cadence.read(r)
	} else {
		err = r.raw.Read(r.callback)
	}
	r.buf = nil
	if err != nil {
		return 0, err
	}
	return r.n, r.err
}

func (r *pollReader) tryRead(fd uintptr) bool {
	for {
		n, _, e := unix.RawSyscall(unix.SYS_READ, fd, uintptr(unsafe.Pointer(&r.buf[0])), uintptr(len(r.buf)))
		switch e {
		case unix.EAGAIN:
			return false
		case unix.EINTR:
			continue
		case 0:
			r.n = int(n)
			if n == 0 {
				r.err = io.EOF
			}
		default:
			r.err = e
		}
		return true
	}
}
