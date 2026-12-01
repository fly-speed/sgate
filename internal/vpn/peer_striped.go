package vpn

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const stripedFrameMax = 16 * 1024

// The kernel independently schedules each authenticated TLS connection. Records
// are round-robin striped, then read in their original order. There is no
// unbounded userspace reorder queue, packet replay, or change to inner TCP.
type stripedConn struct {
	lanes                []net.Conn
	ctx                  context.Context
	cancel               context.CancelFunc
	once                 sync.Once
	rmu, wmu             sync.Mutex
	rseq, wseq           uint64
	remaining            int
	current              net.Conn
	writeBuffer          [stripedFrameMax + 12]byte
	writeFrameMax        int
	rdeadline, wdeadline atomic.Int64
	done                 chan struct{}
}

func newStripedConn(lanes []net.Conn) *stripedConn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &stripedConn{lanes: append([]net.Conn(nil), lanes...), ctx: ctx, cancel: cancel, done: make(chan struct{}), writeFrameMax: stripedFrameMax}
	if runtime.GOOS == "linux" {
		// Spread a ready TLS batch over lanes before one socket accumulates
		// the whole batch. The receive limit stays unchanged for old peers.
		c.writeFrameMax = 4096
	}
	go c.keepalive()
	return c
}
func (c *stripedConn) Close() error {
	c.once.Do(func() {
		c.cancel()
		for _, lane := range c.lanes {
			lane.Close()
		}
	})
	return nil
}
func (c *stripedConn) LocalAddr() net.Addr  { return c.lanes[0].LocalAddr() }
func (c *stripedConn) RemoteAddr() net.Addr { return c.lanes[0].RemoteAddr() }
func stripeDeadline(value int64, limit time.Duration) time.Time {
	t := time.Now().Add(limit)
	if value != 0 {
		configured := time.Unix(0, value)
		if configured.Before(t) {
			t = configured
		}
	}
	return t
}
func (c *stripedConn) SetReadDeadline(t time.Time) error {
	n := int64(0)
	if !t.IsZero() {
		n = t.UnixNano()
	}
	c.rdeadline.Store(n)
	for _, lane := range c.lanes {
		if err := lane.SetReadDeadline(stripeDeadline(n, 6*time.Second)); err != nil {
			return err
		}
	}
	return nil
}
func (c *stripedConn) SetWriteDeadline(t time.Time) error {
	n := int64(0)
	if !t.IsZero() {
		n = t.UnixNano()
	}
	c.wdeadline.Store(n)
	for _, lane := range c.lanes {
		if err := lane.SetWriteDeadline(stripeDeadline(n, 10*time.Second)); err != nil {
			return err
		}
	}
	return nil
}
func (c *stripedConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *stripedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for c.remaining == 0 {
		if c.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		lane := c.lanes[c.rseq%uint64(len(c.lanes))]
		lane.SetReadDeadline(stripeDeadline(c.rdeadline.Load(), 6*time.Second))
		var header [12]byte
		if _, err := io.ReadFull(lane, header[:]); err != nil {
			c.Close()
			return 0, err
		}
		seq, size := binary.BigEndian.Uint64(header[:8]), binary.BigEndian.Uint32(header[8:])
		if seq == math.MaxUint64 && size == 0 {
			continue
		}
		if seq != c.rseq || size == 0 || size > stripedFrameMax {
			c.Close()
			return 0, errors.New("invalid striped TLS record")
		}
		c.rseq++
		c.remaining = int(size)
		c.current = lane
	}
	c.current.SetReadDeadline(stripeDeadline(c.rdeadline.Load(), 6*time.Second))
	n, err := c.current.Read(p[:min(len(p), c.remaining)])
	c.remaining -= n
	if err != nil {
		c.Close()
	} else if n == 0 {
		err = io.ErrNoProgress
		c.Close()
	}
	return n, err
}
func (c *stripedConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		if c.ctx.Err() != nil {
			return written, net.ErrClosed
		}
		if c.wseq == math.MaxUint64 {
			c.Close()
			return written, errors.New("striped TLS sequence exhausted")
		}
		n := min(len(p), c.writeFrameMax)
		frame := c.writeBuffer[:12+n]
		binary.BigEndian.PutUint64(frame[:8], c.wseq)
		binary.BigEndian.PutUint32(frame[8:12], uint32(n))
		copy(frame[12:], p[:n])
		lane := c.lanes[c.wseq%uint64(len(c.lanes))]
		lane.SetWriteDeadline(stripeDeadline(c.wdeadline.Load(), 10*time.Second))
		if err := writeStripedFrame(lane, frame); err != nil {
			c.Close()
			return written, err
		}
		c.wseq++
		written += n
		p = p[n:]
	}
	return written, nil
}
func writeStripedFrame(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrNoProgress
		}
		p = p[n:]
	}
	return nil
}
func writeAllStriped(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrNoProgress
		}
		b = b[n:]
	}
	return nil
}

func (c *stripedConn) keepalive() {
	defer close(c.done)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var ping [12]byte
	binary.BigEndian.PutUint64(ping[:8], math.MaxUint64)
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
		c.wmu.Lock()
		for _, lane := range c.lanes {
			if c.ctx.Err() != nil {
				break
			}
			lane.SetWriteDeadline(stripeDeadline(c.wdeadline.Load(), 10*time.Second))
			if writeStripedFrame(lane, ping[:]) != nil {
				c.Close()
				break
			}
		}
		c.wmu.Unlock()
	}
}
func nativeTLSLanes(c net.Conn) int {
	switch v := c.(type) {
	case *stripedConn:
		return len(v.lanes)
	case *tls.Conn:
		return 1
	default:
		return 0
	}
}
