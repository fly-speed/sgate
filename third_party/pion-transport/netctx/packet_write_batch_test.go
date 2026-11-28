// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package netctx

import (
	"context"
	"io"
	"net"
	"testing"
)

type partialBatchPacket struct {
	immediatePacket
	calls int
}

func (p *partialBatchPacket) WriteBatchTo([][]byte, net.Addr) (int, error) {
	p.calls++
	return 1, io.ErrShortWrite
}
func TestPacketBatchPartialSubmissionIsNeverReplayed(t *testing.T) {
	raw := &partialBatchPacket{}
	c := NewPacketConn(raw).(*packetConn)
	defer c.Close()
	n, err := c.WriteBatchContext(context.Background(), [][]byte{{1}, {2}, {3}}, nil)
	if n != 1 || err != io.ErrShortWrite || raw.calls != 1 {
		t.Fatalf("partial batch replayed: %d %v calls=%d", n, err, raw.calls)
	}
}
