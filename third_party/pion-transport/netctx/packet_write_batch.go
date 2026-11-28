// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package netctx

import (
	"context"
	"io"
	"net"
)

// WritePacketBatch submits complete datagrams synchronously. Partial submissions
// report the accepted prefix and are never replayed by this helper.
func WritePacketBatch(conn net.PacketConn, packets [][]byte, addr net.Addr) (int, error) {
	if writer, ok := conn.(interface {
		WriteBatchTo([][]byte, net.Addr) (int, error)
	}); ok {
		return writer.WriteBatchTo(packets, addr)
	}
	for i, p := range packets {
		n, err := conn.WriteTo(p, addr)
		if err != nil {
			return i, err
		}
		if n != len(p) {
			return i, io.ErrShortWrite
		}
	}
	return len(packets), nil
}

// WriteBatchContext amortizes cancellation registration over one bounded batch.
// The optional API leaves PacketConn's existing interface unchanged.
func (p *packetConn) WriteBatchContext(ctx context.Context, packets [][]byte, addr net.Addr) (int, error) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	select {
	case <-p.closed:
		return 0, ErrClosing
	default:
	}
	if err := p.writeCancellation.begin(ctx); err != nil {
		return 0, err
	}
	n, err := WritePacketBatch(p.nextConn, packets, addr)
	err = p.writeCancellation.finish(ctx, n, err)
	if err == nil && n != len(packets) {
		err = io.ErrShortWrite
	}
	return n, err
}
