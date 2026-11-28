// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build linux

package netctx

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestPacketReadBatchBoundariesAndQuietPacket(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				if host == "::1" && (errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)) {
					t.Skip("IPv6 loopback unavailable on this host")
				}
				t.Fatal(err)
			}
			defer receiver.Close()
			sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			c := NewPacketReadBatch(receiver, 16, 8192)
			if _, ok := c.(*packetReadBatch); !ok {
				t.Fatal("batch read not selected")
			}
			for i := 1; i <= 32; i++ {
				if _, err := sender.WriteToUDP(bytes.Repeat([]byte{byte(i)}, i*13), receiver.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 8192)
			for i := 1; i <= 32; i++ {
				n, from, err := c.ReadFrom(b)
				if err != nil || from.String() != sender.LocalAddr().String() || !bytes.Equal(b[:n], bytes.Repeat([]byte{byte(i)}, i*13)) {
					t.Fatalf("message %d: %d %v %v", i, n, from, err)
				}
			}
			// A lone packet must not wait for a full batch or a later datagram.
			if _, err := sender.WriteToUDP([]byte{42}, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			n, _, err := c.ReadFrom(b)
			if n != 1 || b[0] != 42 || err != nil {
				t.Fatalf("quiet packet waited for batch: %d %v", n, err)
			}
			// An expired socket deadline must not become a permanent cached batch error.
			c.SetReadDeadline(time.Now().Add(-time.Second))
			_, _, err = c.ReadFrom(b)
			if err == nil {
				t.Fatal("expired deadline succeeded")
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			sender.WriteToUDP([]byte{43}, receiver.LocalAddr().(*net.UDPAddr))
			n, _, err = c.ReadFrom(b)
			if n != 1 || b[0] != 43 || err != nil {
				t.Fatalf("deadline reset: %d %v", n, err)
			}
		})
	}
}

func TestPacketReadBatchCloseAndTruncation(t *testing.T) {
	receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	c := NewPacketReadBatch(receiver, 16, 8192)
	sender.WriteToUDP(bytes.Repeat([]byte{7}, 100), receiver.LocalAddr().(*net.UDPAddr))
	sender.WriteToUDP([]byte{8}, receiver.LocalAddr().(*net.UDPAddr))
	c.SetReadDeadline(time.Now().Add(time.Second))
	var tiny [3]byte
	if n, _, err := c.ReadFrom(tiny[:]); n != 3 || err != nil || tiny != [3]byte{7, 7, 7} {
		t.Fatalf("truncation: %d %v", n, err)
	}
	var next [10]byte
	if n, _, err := c.ReadFrom(next[:]); n != 1 || next[0] != 8 || err != nil {
		t.Fatalf("datagram tail leaked: %d %v", n, err)
	}
	c.Close()
	if _, _, err := c.ReadFrom(next[:]); err == nil {
		t.Fatal("closed read succeeded")
	}
}

func TestPacketWriteBatchPreservesGSOAndOrdinaryDatagramBoundaries(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	writer := NewPacketReadBatch(sender, 16, 8192).(*packetReadBatch)
	receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, sizes := range [][]int{{1000, 1000, 1000, 1000}, {40, 40}, {800, 1000, 900}, {1000, 1000}} {
		packets := make([][]byte, len(sizes))
		for i, n := range sizes {
			packets[i] = bytes.Repeat([]byte{byte(i + 1)}, n)
		}
		n, err := writer.WriteBatchTo(packets, receiver.LocalAddr())
		if n != len(packets) || err != nil {
			t.Fatalf("write batch: %d %v", n, err)
		}
		var b [8192]byte
		for i, want := range packets {
			n, _, err := receiver.ReadFrom(b[:])
			if err != nil || !bytes.Equal(b[:n], want) {
				t.Fatalf("datagram %d size %d: %d %v", i, len(want), n, err)
			}
		}
		writer.gsoDisabled.Store(true) // also pin the ordinary sendmmsg fallback
	}
}
