//go:build linux

package vpn

import (
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	tlsReceivePending uint32 = iota
	tlsReceiveFullRecord
	tlsReceivePassthrough
)

type tlsReceiveListener struct{ net.Listener }

func newTLSReceiveListener(l net.Listener) net.Listener { return &tlsReceiveListener{l} }
func (l *tlsReceiveListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return c, nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return c, nil
	}
	return &tlsReceiveConn{Conn: c, raw: raw, lowat: 1}, nil
}

// Track only ciphertext record boundaries, below crypto/tls. Wait thresholds
// never exceed an already announced record body or the caller's read capacity.
// A new or partial header uses ordinary one-byte readiness. Even a short body
// never waits for bytes from a subsequent record. HTTP Upgrade selects the mode;
// WSS and TCP may both select full-record reads after HTTP Upgrade.
// TLS authentication, lengths and error reporting remain crypto/tls's job.
type tlsReceiveConn struct {
	net.Conn
	readMu      sync.Mutex
	raw         syscall.RawConn
	lowat       int
	header      [5]byte
	headerBytes int
	remaining   int
	disabled    bool
	mode        atomic.Uint32
}

func (c *tlsReceiveConn) Read(p []byte) (int, error) {
	if c.mode.Load() == tlsReceivePassthrough {
		return c.Conn.Read(p)
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	want := 1
	if c.mode.Load() == tlsReceiveFullRecord && !c.disabled && c.remaining > 0 && len(p) > 0 {
		want = min(c.remaining, len(p))
	}
	if want != c.lowat && c.raw != nil {
		var setErr error
		err := c.raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT, want) })
		if err != nil {
			return 0, err
		}
		if setErr != nil {
			if c.lowat != 1 {
				return 0, setErr
			}
			c.raw = nil
			c.disabled = true
		} else {
			c.lowat = want
		}
	}
	n, err := c.Conn.Read(p)
	if n > 0 && !c.disabled && c.mode.Load() != tlsReceivePassthrough {
		c.observe(p[:n])
	}
	return n, err
}

// Choose once, after the existing HTTP Upgrade has identified the transport.
// The atomic mode does not wait for a speculative net/http background read.
func setTLSReceiveMode(conn net.Conn, fullRecord bool) {
	for {
		switch c := conn.(type) {
		case *tlsWriteBatchConn:
			conn = c.Conn
		case *tls.Conn:
			conn = c.NetConn()
		case *tlsReceiveConn:
			mode := tlsReceivePassthrough
			if fullRecord {
				mode = tlsReceiveFullRecord
			}
			c.mode.CompareAndSwap(tlsReceivePending, mode)
			return
		default:
			return
		}
	}
}
func (c *tlsReceiveConn) observe(p []byte) {
	for len(p) > 0 {
		if c.remaining > 0 {
			n := min(c.remaining, len(p))
			c.remaining -= n
			p = p[n:]
			if len(p) == 0 {
				return
			}
		}
		n := copy(c.header[c.headerBytes:], p)
		c.headerBytes += n
		p = p[n:]
		if c.headerBytes < 5 {
			return
		}
		if c.header[0] < 20 || c.header[0] > 23 || c.header[1] != 3 || c.header[2] > 4 {
			c.disabled = true
			return
		}
		c.remaining = int(c.header[3])<<8 | int(c.header[4])
		c.headerBytes = 0
		if c.remaining > 18432 {
			c.disabled = true
			return
		}
	}
}
