// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build linux

package netctx

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// WriteBatchTo uses UDP_SEGMENT for equal-sized bulk records, otherwise
// sendmmsg. GSO rejection with zero submissions falls back once to ordinary
// datagrams; successful or partially submitted data is never replayed.
func (c *packetReadBatch) WriteBatchTo(packets [][]byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(packets) == 0 {
		return 0, nil
	}
	if len(packets) > 16 {
		return 0, io.ErrShortBuffer
	}
	size := len(packets[0])
	equal := len(packets) > 1 && size >= 512 && len(packets)*size <= 65535
	for _, p := range packets {
		equal = equal && len(p) == size
	}
	if equal && !c.gsoDisabled.Load() {
		var control [64]byte
		oob := control[:unix.CmsgSpace(2)]
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		h.Level = unix.IPPROTO_UDP
		h.Type = unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
		binary.NativeEndian.PutUint16(oob[unix.CmsgSpace(0):], uint16(size))
		message := [1]ipv4.Message{{Buffers: packets, Addr: addr, OOB: oob}}
		n, err := c.reader.WriteBatch(message[:], 0)
		if n > 0 {
			return len(packets), err
		}
		if !errors.Is(err, unix.EIO) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOPROTOOPT) && !errors.Is(err, unix.EOPNOTSUPP) {
			if err == nil {
				err = io.ErrNoProgress
			}
			return 0, err
		}
		c.gsoDisabled.Store(true)
	}
	var storage [16]ipv4.Message
	messages := storage[:len(packets)]
	for i := range packets {
		messages[i].Buffers = packets[i : i+1]
		messages[i].Addr = addr
	}
	return writeUDPMessages(c.reader, messages)
}

// sendmmsg may successfully submit only a prefix, without returning an error.
// Continue from the first unsent message. The socket's existing write deadline
// and runtime poller bound backpressure; accepted datagrams are never replayed.
func writeUDPMessages(writer interface {
	WriteBatch([]ipv4.Message, int) (int, error)
}, messages []ipv4.Message) (int, error) {
	sent := 0
	for sent < len(messages) {
		n, err := writer.WriteBatch(messages[sent:], 0)
		if n < 0 || n > len(messages)-sent {
			return sent, io.ErrShortWrite
		}
		sent += n
		if err != nil {
			return sent, err
		}
		if n == 0 {
			return sent, io.ErrNoProgress
		}
	}
	return sent, nil
}
