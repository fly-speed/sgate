// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !linux

package netctx

import "net"

// NewPacketReadBatch retains ordinary datagram reads on other platforms.
func NewPacketReadBatch(conn net.PacketConn, count, maxPacket int) net.PacketConn { return conn }
