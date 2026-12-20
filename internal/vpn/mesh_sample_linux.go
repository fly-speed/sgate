package vpn

import (
	"crypto/tls"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func meshTCPSample(c connection, now time.Time) (s meshSample) {
	r, ok := c.(*recordConnection)
	if !ok {
		return
	}
	raw := r.raw
	if b, ok := raw.(*bufferedConnection); ok {
		raw = b.Conn
	}
	if tlsConn, ok := raw.(*tls.Conn); ok {
		raw = tlsConn.NetConn()
	}
	tcp, ok := raw.(*net.TCPConn)
	if !ok {
		return
	}
	fd, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = fd.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			s = meshSample{now, info.Bytes_acked, uint64(info.Data_segs_out), uint64(info.Total_retrans), time.Duration(info.Rtt) * time.Microsecond}
		}
	})
	return
}
