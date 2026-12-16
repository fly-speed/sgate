package vpn

import (
	"context"

	"io"
)

func (c quicConnection) receiveDatagrams(ctx context.Context, dst [][]byte) ([][]byte, error) {
	if cap(dst) == 0 {
		return nil, io.ErrShortBuffer
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n, err := c.ReceiveDatagrams(ctx, dst[:min(cap(dst), reliableBatchPackets)])
	return dst[:n], err
}
