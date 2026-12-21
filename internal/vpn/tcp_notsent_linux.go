package vpn

import (
	"crypto/tls"
	"net"

	"golang.org/x/sys/unix"
)

// Both client and accepted mesh sockets can be wrapped by HTTP buffering,
// TLS and the Linux record reader. Unwrap only for socket operations.
func underlyingTCP(conn net.Conn) *net.TCPConn {
	for {
		if b, ok := conn.(*bufferedConnection); ok {
			conn = b.Conn
			continue
		}
		if batched, ok := conn.(*tlsWriteBatchConn); ok {
			conn = batched.Conn
			continue
		}
		if tlsConn, ok := conn.(*tls.Conn); ok {
			conn = tlsConn.NetConn()
			continue
		}
		if received, ok := conn.(*tlsReceiveConn); ok {
			conn = received.Conn
			continue
		}
		break
	}
	tcp, _ := conn.(*net.TCPConn)
	return tcp
}

func setTCPNotSentLowat(conn net.Conn, bytes int) error {
	tcp := underlyingTCP(conn)
	if tcp == nil {
		return unix.ENOTSOCK
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes)
	}); err != nil {
		return err
	}
	return socketErr
}

// Limit unacknowledged data on the disposable socket only.
func meshBulkTimeout(c net.Conn, lossy, protected bool) {
	ms := 2500
	if lossy {
		ms = 6000
	}
	if protected {
		ms = 10000
	}
	if t := underlyingTCP(c); t != nil {
		if fd, e := t.SyscallConn(); e == nil {
			_ = fd.Control(func(v uintptr) { _ = unix.SetsockoptInt(int(v), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, ms) })
		}
	}
}
