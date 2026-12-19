package vpn

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	ip4 "golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// The dialer owns a dedicated socket. Never delay a shared listener.
type meshBatchSocket struct {
	*net.UDPConn
	reader interface {
		ReadBatch([]ip4.Message, int) (int, error)
	}
	peer    *net.UDPAddr
	metrics atomic.Pointer[meshQUICMetrics]
	window  meshReadWindow
	width   int
}

func (s *meshBatchSocket) MeshWriteSocket() *net.UDPConn { return s.UDPConn }

// Only quic.Dial owns this connected IPv4 socket. All subsequent
// QUIC sends must specify a TOS override unless they request ECT(0).
func (s *meshBatchSocket) EnableMeshECT0() bool {
	if s.peer == nil || s.peer.IP.To4() == nil {
		return false
	}
	raw, err := s.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		tos, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS)
		if e == nil && tos == 0 {
			ok = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 2) == nil
		}
	})
	return err == nil && ok
}

// A fixed IPv4 dialer can reuse the kernel destination cache. Listeners
// must remain unconnected to support multiple peers and NAT rebinding.
// Never redirect a packet for a different address to the connected peer.
func (s *meshBatchSocket) WriteMsgUDP(p, oob []byte, dst *net.UDPAddr) (int, int, error) {
	if s.peer != nil {
		if dst == nil || dst.Port != s.peer.Port || !dst.IP.Equal(s.peer.IP) {
			return 0, 0, net.ErrWriteToConnected
		}
		dst = nil
	}
	return s.UDPConn.WriteMsgUDP(p, oob, dst)
}

func (s *meshBatchSocket) WriteTo(p []byte, dst net.Addr) (int, error) {
	if s.peer == nil {
		return s.UDPConn.WriteTo(p, dst)
	}
	addr, _ := dst.(*net.UDPAddr)
	n, _, err := s.WriteMsgUDP(p, nil, addr)
	return n, err
}

func (*meshBatchSocket) MeshReadBatchSize() int { return 32 }

func (s *meshBatchSocket) ReadBatch(ms []ip4.Message, flags int) (int, error) {
	m := s.metrics.Load()
	if d := s.window.delay(m); d > 0 {
		time.Sleep(d)
	}
	// x/net prepares one message header and iovec for every offered
	// slot. Pay for the full vector only after a burst fills a short read.
	if s.width == 0 {
		s.width = 4
	}
	ms = ms[:min(len(ms), s.width)]
	n, err := s.reader.ReadBatch(ms, flags)
	// The amd64 nonblocking reader can handle eight slots without
	// preparing x/net's larger vector. A single four-packet spike
	// need not leave that path. Full reads still drain immediately.
	if n == len(ms) && n > 0 {
		if n <= 4 {
			s.width = 8
		} else {
			s.width = 32
		}

	} else if n <= 2 && s.window.lastBatch <= 2 {
		s.width = 4
	} else if s.width == 32 && n <= 4 && s.window.lastBatch <= 4 {
		s.width = 8
	}
	size := 0
	if n > 0 && err == nil {
		if m != nil {
			m.readBatches.Add(1)
			m.readMessages.Add(uint64(n))
		}
		// A leading transport ACK need not break a burst of data.
		// Require at least one bulk datagram; ACK-only reads stay immediate.
		for _, msg := range ms[:n] {
			size = max(size, msg.N)
			if size >= 1000 {
				break
			}
		}
	}
	s.window.observe(time.Now(), n, len(ms), size)
	return n, err
}

func dialMeshQUIC(ctx context.Context, address string, t *tls.Config) (*quic.Conn, *meshQUICMetrics, error) {
	dest, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, nil, err
	}
	// A dedicated socket has one resolved destination family. Avoid
	// IPv4-mapped IPv6 send and receive processing on IPv4 paths.
	network := "udp6"
	if dest.IP.To4() != nil {
		network = "udp4"
	}
	var udp *net.UDPConn
	if network == "udp4" && !dest.IP.IsUnspecified() && !dest.IP.IsMulticast() {
		udp, err = net.DialUDP(network, nil, dest)
	} else {
		udp, err = net.ListenUDP(network, nil)
	}
	if err != nil {
		return nil, nil, err
	}
	peer, _ := udp.RemoteAddr().(*net.UDPAddr)
	s := &meshBatchSocket{UDPConn: udp, peer: peer}
	if fast, ok := meshFastSocket(udp).(interface {
		ReadBatch([]ip4.Message, int) (int, error)
	}); ok {
		s.reader = fast
	} else {
		s.reader = ip4.NewPacketConn(udp)
	}
	c, err := quic.Dial(ctx, s, dest, t, meshQUICConfig())
	if err != nil {
		udp.Close()
		return nil, nil, err
	}
	context.AfterFunc(c.Context(), func() { udp.Close() })
	m := takeMeshQUICMetrics(c)
	s.metrics.Store(m)
	return c, m, nil
}
