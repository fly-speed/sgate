// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build linux

package netctx

import (
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/net/ipv4"
)

// NewPacketReadBatch preserves datagram boundaries while draining up to count
// ready UDP messages per read syscall. It never waits to fill a batch: Go's UDP
// socket is nonblocking and ReadBatch polls only when no message is available.
// maxPacket is the caller's existing receive limit; larger messages retain its
// existing truncation policy. Other PacketConns keep their ordinary read path.
func NewPacketReadBatch(conn net.PacketConn, count, maxPacket int) net.PacketConn {
	udp, ok := conn.(*net.UDPConn)
	if !ok || count < 2 || count > 64 || maxPacket < 1 || maxPacket > 65535 {
		return conn
	}
	return &packetReadBatch{PacketConn: conn, reader: ipv4.NewPacketConn(udp), count: count, maxPacket: maxPacket}
}

type packetReadBatch struct {
	net.PacketConn
	mu               sync.Mutex
	reader           *ipv4.PacketConn
	count, maxPacket int
	messages         []ipv4.Message
	next, available  int
	pending          error
	closed           atomic.Bool
	gsoDisabled      atomic.Bool
}

func (c *packetReadBatch) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	if c.next == c.available {
		if c.pending != nil {
			err := c.pending
			c.pending = nil
			return 0, nil, err
		}
		if c.messages == nil {
			c.messages = make([]ipv4.Message, c.count)
			arena := make([]byte, c.count*c.maxPacket)
			for i := range c.messages {
				c.messages[i].Buffers = [][]byte{arena[i*c.maxPacket : (i+1)*c.maxPacket : (i+1)*c.maxPacket]}
			}
		}
		c.available, c.pending = c.reader.ReadBatch(c.messages, 0)
		c.next = 0
		if c.available <= 0 {
			c.available = 0
			err := c.pending
			c.pending = nil
			return 0, nil, err
		}
	}
	msg := &c.messages[c.next]
	c.next++
	return copy(p, msg.Buffers[0][:msg.N]), msg.Addr, nil
}

func (c *packetReadBatch) Close() error { c.closed.Store(true); return c.PacketConn.Close() }
