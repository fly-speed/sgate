package vpn

import (
	"time"

	"golang.org/x/sys/unix"
)

func meshTCPSample(c connection, now time.Time) meshSample {
	s, _ := meshTCPProgress(c, now)
	return s
}
func meshTCPProgress(c connection, now time.Time) (s meshSample, pending bool) {
	r, ok := c.(*recordConnection)
	if !ok {
		return
	}
	tcp := underlyingTCP(r.raw)
	if tcp == nil {
		return
	}
	fd, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = fd.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			pending = info.Unacked > 0 || info.Notsent_bytes > 0
			s = meshSample{now, info.Bytes_acked, uint64(info.Data_segs_out), uint64(info.Total_retrans), time.Duration(info.Rtt) * time.Microsecond}
		}
	})
	return
}
