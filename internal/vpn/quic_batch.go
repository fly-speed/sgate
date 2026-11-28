package vpn

import (
	"context"
	"errors"
	"io"
)

// quic-go v0.54 delivers queued DATAGRAMs before consulting the waiting context.
// An already cancelled context therefore probes its existing receive queue
// without a timer, extra goroutine or waiting for another flow. Keep the real
// QUIC regression test when upgrading that dependency.
var quicDrainContext = func() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}()

func (c quicConnection) receiveDatagrams(ctx context.Context, dst [][]byte) ([][]byte, error) {
	if cap(dst) == 0 {
		return nil, io.ErrShortBuffer
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	packet, err := c.ReceiveDatagram(ctx)
	if err != nil {
		return nil, err
	}
	dst = append(dst[:0], packet)
	for len(dst) < min(cap(dst), reliableBatchPackets) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		packet, err = c.ReceiveDatagram(quicDrainContext)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return dst, nil
			}
			// Deliver the successfully read prefix. Connection closure is sticky and
			// will be reported by the next receive, after synchronous delivery.
			return dst, nil
		}
		dst = append(dst, packet)
	}
	return dst, nil
}
