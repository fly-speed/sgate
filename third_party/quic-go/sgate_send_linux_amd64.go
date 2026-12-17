package quic

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"unsafe"
)

// Called inside RawConn.Control only for single nonblocking IPv4 sends.
func meshSendmsg(fd uintptr, data, oob []byte, dst *unix.SockaddrInet4) error {
	if len(data) == 0 || len(data) > 2048 || dst.Port < 0 || dst.Port > 65535 {
		_, err := unix.SendmsgN(int(fd), data, oob, dst, unix.MSG_DONTWAIT)
		return err
	}
	addr := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: dst.Addr}
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&addr.Port))[:], uint16(dst.Port))
	iov := unix.Iovec{Base: &data[0], Len: uint64(len(data))}
	msg := unix.Msghdr{Name: (*byte)(unsafe.Pointer(&addr)), Namelen: unix.SizeofSockaddrInet4, Iov: &iov, Iovlen: 1}
	if len(oob) > 0 {
		msg.Control = &oob[0]
		msg.Controllen = uint64(len(oob))
	}
	_, _, errno := unix.RawSyscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&msg)), unix.MSG_DONTWAIT)
	if errno != 0 {
		return errno
	}
	return nil
}
