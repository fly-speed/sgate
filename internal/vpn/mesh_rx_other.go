//go:build !linux

package vpn

import (
	"context"
	"crypto/tls"
	"github.com/quic-go/quic-go"
)

func dialMeshQUIC(ctx context.Context, address string, t *tls.Config) (*quic.Conn, *meshQUICMetrics, error) {
	c, err := quic.DialAddr(ctx, address, t, meshQUICConfig())
	if err != nil {
		return nil, nil, err
	}
	return c, takeMeshQUICMetrics(c), nil
}
