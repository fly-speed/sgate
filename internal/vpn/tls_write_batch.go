package vpn

import (
	"io"
	"net"
	"sync"
)

// TLS records retain their ordinary wire format. Buffer above TLS only during
// one bounded scheduler write, joining multiple <=8 KiB WSS messages
// into fewer TLS records and socket writes. Handshakes/control writes normally pass
// straight through; there is no timer or wait for additional packets.
type tlsWriteBatchConn struct {
	net.Conn
	mu       sync.Mutex
	batching bool
	buffer   []byte
}

func (c *tlsWriteBatchConn) begin() {
	c.mu.Lock()
	c.batching = true
	c.mu.Unlock()
}
func (c *tlsWriteBatchConn) end(abort bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.batching = false
	defer func() { c.buffer = c.buffer[:0] }()
	if abort {
		return nil
	}
	return writeAll(c.Conn, c.buffer)
}
func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
func (c *tlsWriteBatchConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.batching {
		return c.Conn.Write(p)
	}
	// Bound memory even if TLS emits extra protocol records concurrently.
	const limit = 64 * 1024
	if len(c.buffer)+len(p) > limit {
		if err := writeAll(c.Conn, c.buffer); err != nil {
			return 0, err
		}
		c.buffer = c.buffer[:0]
		if len(p) > limit {
			return c.Conn.Write(p)
		}
	}
	c.buffer = append(c.buffer, p...)
	return len(p), nil
}
