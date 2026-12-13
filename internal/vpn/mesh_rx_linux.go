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
	reader  *ip4.PacketConn
	metrics atomic.Pointer[meshQUICMetrics]
	window  meshReadWindow
}

func (s *meshBatchSocket) ReadBatch(ms []ip4.Message, flags int) (int, error) {
	if d := s.window.delay(s.metrics.Load()); d > 0 {
		time.Sleep(d)
	}
	n, err := s.reader.ReadBatch(ms, flags)
	size := 0
	if n > 0 && err == nil {
		size = ms[0].N
	}
	s.window.observe(time.Now(), n, len(ms), size)
	return n, err
}

func dialMeshQUIC(ctx context.Context, address string, t *tls.Config) (*quic.Conn, *meshQUICMetrics, error) {
	dest, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, nil, err
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, nil, err
	}
	s := &meshBatchSocket{UDPConn: udp, reader: ip4.NewPacketConn(udp)}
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
