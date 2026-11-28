// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package net

import (
	"errors"
	"net"
	"testing"
)

func TestPacketBufferLimitDropsNewestAndKeepsFIFOAfterWrap(t *testing.T) {
	b := NewPacketBufferWithLimit(3)
	defer b.Close()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	for cycle := 0; cycle < 4; cycle++ {
		for i := 0; i < 3; i++ {
			if n, err := b.WriteTo([]byte{byte(cycle*3 + i)}, addr); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		if n, err := b.WriteTo([]byte{255}, addr); n != 0 || !errors.Is(err, ErrPacketBufferFull) {
			t.Fatal("overflow not bounded", n, err)
		}
		if len(b.packets) != 3 {
			t.Fatal("allocation exceeded limit", len(b.packets))
		}
		for i := 0; i < 3; i++ {
			var p [1]byte
			n, _, err := b.ReadFrom(p[:])
			if n != 1 || err != nil || p[0] != byte(cycle*3+i) {
				t.Fatal("FIFO changed", n, err, p)
			}
		}
	}
}
