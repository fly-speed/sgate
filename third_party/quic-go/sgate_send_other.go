//go:build linux && !amd64

package quic

import "golang.org/x/sys/unix"

func meshSendmsg(fd uintptr, data, oob []byte, dst *unix.SockaddrInet4) error {
	_, err := unix.SendmsgN(int(fd), data, oob, dst, unix.MSG_DONTWAIT)
	return err
}
