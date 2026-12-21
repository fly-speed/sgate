package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"golang.org/x/sys/unix"
	"net"
)

// Only plain IPv4 UDP sockets and the explicitly opted-in mesh reader
// permit raw writes. Never bypass an arbitrary PacketConn wrapper.
func newInlineWriter(conn sendConn) inlineWrite {
	sc, ok := conn.(*sconn)
	if !ok {
		return nil
	}
	c, ok := sc.rawConn.(*oobConn)
	if !ok {
		return nil
	}
	var udp *net.UDPConn
	switch x := c.OOBCapablePacketConn.(type) {
	case *net.UDPConn:
		udp = x
	case interface{ MeshWriteSocket() *net.UDPConn }:
		udp = x.MeshWriteSocket()
	default:
		return nil
	}
	if udp == nil {
		return nil
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return nil
	}
	family := 0
	if raw.Control(func(fd uintptr) { family, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN) }) != nil || family != unix.AF_INET {
		return nil
	}
	// Reuse the callback and sockaddr. Only the single producer touches
	// this scratch space; Control pins the descriptor until sendmsg returns.
	peer, _ := udp.RemoteAddr().(*net.UDPAddr)
	var dst unix.SockaddrInet4
	target := &dst
	if peer != nil {
		target = nil
	}
	// A dedicated mesh dialer has one inline producer. After QUIC
	// stops using ECT(0), avoid a per-message IP_TOS override and the
	// resulting route lookup for every connected UDP send. Fallback
	// writers always specify their mark explicitly on this socket.
	defaultECN := protocol.ECT0
	nonRun := 0
	var data, oob []byte
	var writeErr error
	write := func(fd uintptr) {
		writeErr = meshSendmsg(fd, data, oob, target)
	}
	return func(p []byte, ecn protocol.ECN, segment uint16) (bool, error) {
		// Only the dedicated connected mesh socket has one destination.
		// The queue still owns GSO fallback and segmentation on errors.
		batch := segment > 0 && len(p) > int(segment)
		if batch && (peer == nil || !c.capabilities().GSO || sc.gotGSOError || len(p) > 16*1024) {
			return false, nil
		}
		// Keep the initial permission retry on the original path.
		if !sc.wroteFirstPacket {
			return false, nil
		}
		ai := sc.remoteAddrInfo.Load()
		addr, ok := ai.addr.(*net.UDPAddr)
		if !ok || addr.IP.To4() == nil {
			return false, nil
		}
		if peer != nil {
			if addr.Port != peer.Port || !addr.IP.Equal(peer.IP) {
				return false, nil
			}
		} else {
			dst.Port = addr.Port
			copy(dst.Addr[:], addr.IP.To4())
		}
		data, oob = p, ai.oob
		if batch {
			oob = appendUDPSegmentSizeMsg(oob, segment)
		}
		if c.meshECT0 && ecn == protocol.ECNUnsupported {
			ecn = protocol.ECNNon
		}
		if c.meshECT0 && peer != nil && nonRun < 16 {
			if ecn != protocol.ECNNon {
				nonRun = 0
			} else if nonRun++; nonRun == 16 {
				// Attempt once. A later ECT probe still uses its exact
				// requested mark, without changing the default again.
				_ = raw.Control(func(fd uintptr) {
					tos, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS)
					if err == nil && tos == 2 && unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 0) == nil {
						defaultECN = protocol.ECNNon
					}
				})
			}
		}
		if ecn != protocol.ECNUnsupported && !(c.meshECT0 && ecn == defaultECN) {
			oob = appendIPv4ECNMsg(oob, ecn)
		}
		err := raw.Control(write)
		data, oob = nil, nil
		if err != nil {
			return false, err
		}
		if batch && writeErr != nil {
			return false, nil
		}
		switch writeErr {
		case nil:
			return true, nil
		case unix.EINTR, unix.EAGAIN:
			return false, nil
		default:
			return false, writeErr
		}
	}
}
