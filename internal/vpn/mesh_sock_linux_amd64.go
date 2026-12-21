package vpn

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"

	ip4 "golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Used only on owned IPv4 mesh sockets. RawConn.Read still parks in the
// Go poller on EAGAIN. Limit the no-scheduler syscall to a short vector;
// large bulk reads use the x/net implementation.
type meshSocketReader struct {
	*net.UDPConn
	peer     *net.UDPAddr
	raw      syscall.RawConn
	callback func(uintptr) bool
	hdr      [8]struct {
		msg  unix.Msghdr
		size uint32
		_    uint32
	}
	addr     [8]unix.RawSockaddrInet4
	iov      [8]unix.Iovec
	count, n int
	parked   bool
	singles  uint8
	// Test-only opt-in. Sparse reads regressed burst recovery in the TUN lab.
	sparse   bool
	err      error
	fallback *ip4.PacketConn
}

func (r *meshSocketReader) MeshWriteSocket() *net.UDPConn { return r.UDPConn }

func meshFastSocket(c net.PacketConn) net.PacketConn {
	u, ok := c.(*net.UDPConn)
	if !ok {
		return c
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return c
	}
	var family int
	if raw.Control(func(fd uintptr) { family, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN) }) != nil || family != unix.AF_INET {
		return c
	}
	peer, _ := u.RemoteAddr().(*net.UDPAddr)
	r := &meshSocketReader{UDPConn: u, peer: peer, sparse: peer != nil, raw: raw, fallback: ip4.NewPacketConn(u)}
	// Callback owns these descriptors for the lifetime of the socket.
	// The kernel only changes lengths and flags. Caller buffers are
	// installed for one read and released before returning.
	for i := range r.hdr {
		msg := &r.hdr[i].msg
		if peer == nil {
			msg.Name = (*byte)(unsafe.Pointer(&r.addr[i]))
		}
		msg.Iov = &r.iov[i]
		msg.Iovlen = 1
	}
	enableMeshTimestamps(raw)
	r.callback = r.read
	return r
}

func (r *meshSocketReader) read(fd uintptr) bool {
	for {
		var n uintptr
		var errno unix.Errno
		if r.count == 1 {
			n, _, errno = unix.RawSyscall(unix.SYS_RECVMSG, fd, uintptr(unsafe.Pointer(&r.hdr[0].msg)), unix.MSG_DONTWAIT)
			if errno == 0 {
				r.hdr[0].size = uint32(n)
				n = 1 // A zero-length UDP payload is still a datagram.
			}
		} else {
			n, _, errno = unix.RawSyscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.hdr[0])), uintptr(r.count), unix.MSG_DONTWAIT, 0, 0)
		}
		measureMeshReceive(n, r.count == 1)
		switch errno {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			r.parked = true
			meshReadWouldBlock()
			return false
		case 0:
			r.n = int(n)
			if r.sparse && r.parked && n == 1 {
				r.singles = min(r.singles+1, 4)
			} else {
				r.singles = 0
			}
		default:
			r.err = errno
		}
		return true
	}
}

func (r *meshSocketReader) ReadBatch(ms []ip4.Message, flags int) (int, error) {
	if flags != 0 || len(ms) == 0 || len(ms) > len(r.hdr) || r.raw == nil {
		return r.fallback.ReadBatch(ms, flags)
	}
	// After four readiness waits each returning one packet, skip preparing
	// seven unused message headers and the kernel's speculative second read.
	// Never skip the nonblocking probe before parking (edge-triggered fd).
	// An immediate receive restores the full vector for the next drain.
	if r.sparse && r.singles >= 4 {
		ms = ms[:1]
	}
	r.parked = false
	for i := range ms {
		if len(ms[i].Buffers) != 1 || len(ms[i].Buffers[0]) == 0 || len(ms[i].OOB) == 0 {
			return r.fallback.ReadBatch(ms, flags)
		}
	}
	for i := range ms {
		buf := ms[i].Buffers[0]
		r.iov[i] = unix.Iovec{Base: &buf[0], Len: uint64(len(buf))}
		msg := &r.hdr[i].msg
		if r.peer == nil {
			msg.Namelen = unix.SizeofSockaddrInet4
		}
		msg.Control, msg.Controllen = &ms[i].OOB[0], uint64(len(ms[i].OOB))
		msg.Flags = 0
	}
	r.count, r.n, r.err = len(ms), 0, nil
	err := r.raw.Read(r.callback)
	r.observeMeshRead(ms)
	// QUIC can retain an address after the next read. Allocate only
	// for slots returned by the kernel, with independent, fixed-width
	// address storage in one bounded block (at most eight peers).
	// Connected dialers only receive from their fixed peer. QUIC
	// treats the peer address as immutable for the life of this socket.
	count := r.n
	if r.peer != nil {
		count = 0
	}
	peers := make([]struct {
		addr net.UDPAddr
		ip   [net.IPv6len]byte
	}, count)
	for i := 0; i < r.n; i++ {
		m := &ms[i]
		m.N, m.NN, m.Flags = int(r.hdr[i].size), int(r.hdr[i].msg.Controllen), int(r.hdr[i].msg.Flags)
		if r.peer != nil {
			m.Addr = r.peer
			continue
		}
		src := &r.addr[i]
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&src.Port))[:])
		peer := &peers[i]
		peer.ip[10], peer.ip[11] = 0xff, 0xff
		copy(peer.ip[12:], src.Addr[:])
		peer.addr.IP, peer.addr.Port = peer.ip[:], int(port)
		m.Addr = &peer.addr
	}
	for i := 0; i < r.count; i++ {
		r.iov[i].Base = nil
		r.hdr[i].msg.Control = nil
	}
	if err != nil {
		return 0, err
	}
	if r.err == unix.ENOSYS || r.err == unix.EPERM {
		r.raw = nil
		return r.fallback.ReadBatch(ms, flags)
	}
	return r.n, r.err
}
