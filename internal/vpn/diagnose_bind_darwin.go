//go:build darwin

package vpn

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindDiagnosticInterface(dialer *net.Dialer, name string) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	dialer.Control = func(network, _ string, conn syscall.RawConn) error {
		var bindErr error
		if err := conn.Control(func(fd uintptr) {
			if network == "udp6" || network == "tcp6" {
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
			} else {
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			}
		}); err != nil {
			return err
		}
		return bindErr
	}
	return nil
}
