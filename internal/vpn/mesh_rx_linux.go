package vpn

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	ip4 "golang.org/x/net/ipv4"
)

// The dialer owns a dedicated socket. Never delay a shared listener.
type meshBatchSocket struct {
	*net.UDPConn
	reader interface {
		ReadBatch([]ip4.Message, int) (int, error)
	}
	metrics atomic.Pointer[meshQUICMetrics]
	window  meshReadWindow
	width   int
}

func (s *meshBatchSocket) MeshWriteSocket() *net.UDPConn { return s.UDPConn }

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
	if n == len(ms) {
		s.width = 32
	} else if n <= 2 && s.window.lastBatch <= 2 {
		s.width = 4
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
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, nil, err
	}
	s := &meshBatchSocket{UDPConn: udp}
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
