package quic

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"unsafe"
)

// Called inside RawConn.Control only for single nonblocking IPv4 sends.
func meshSendmsg(fd uintptr, data, oob []byte, dst *unix.SockaddrInet4) error {
	if len(data) == 0 || len(data) > 2048 || dst != nil && (dst.Port < 0 || dst.Port > 65535) {
		var to unix.Sockaddr
		if dst != nil {
			to = dst
		}
		_, err := unix.SendmsgN(int(fd), data, oob, to, unix.MSG_DONTWAIT)
		return err
	}
	if dst == nil && len(oob) == 0 {
		_, _, errno := unix.RawSyscall6(unix.SYS_SENDTO, fd, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), unix.MSG_DONTWAIT, 0, 0)
		measureMeshSend(errno != 0)
		if errno != 0 {
			return errno
		}
		return nil
	}
	iov := unix.Iovec{Base: &data[0], Len: uint64(len(data))}
	msg := unix.Msghdr{Iov: &iov, Iovlen: 1}
	if dst != nil {
		addr := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: dst.Addr}
		binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&addr.Port))[:], uint16(dst.Port))
		msg.Name = (*byte)(unsafe.Pointer(&addr))
		msg.Namelen = unix.SizeofSockaddrInet4
	}
	if len(oob) > 0 {
		msg.Control = &oob[0]
		msg.Controllen = uint64(len(oob))
	}
	_, _, errno := unix.RawSyscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&msg)), unix.MSG_DONTWAIT)
	measureMeshSend(errno != 0)
	if errno != 0 {
		return errno
	}
	return nil
}
