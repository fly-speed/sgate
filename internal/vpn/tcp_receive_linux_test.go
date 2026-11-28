//go:build linux

package vpn

import (
	"bytes"
	"crypto/tls"
	"net"
	"syscall"
	"testing"
)

type receiveBytesConn struct {
	net.Conn
	data *bytes.Reader
}

func (c *receiveBytesConn) Read(p []byte) (int, error) { return c.data.Read(p) }

type receiveInvalidFD struct{ forbidden bool }

func (r receiveInvalidFD) Control(f func(uintptr)) error {
	if r.forbidden {
		panic("passthrough unexpectedly changed socket readiness")
	}
	f(^uintptr(0)) // exercise the real setsockopt error, without changing a socket
	return nil
}
func (receiveInvalidFD) Read(func(uintptr) bool) error  { panic("unexpected raw read") }
func (receiveInvalidFD) Write(func(uintptr) bool) error { panic("unexpected raw write") }

func TestTLSReceiveModeSelectionAndSafeOptionFailure(t *testing.T) {
	plain := &receiveBytesConn{data: bytes.NewReader([]byte{9})}
	ws := &tlsReceiveConn{Conn: plain, raw: receiveInvalidFD{forbidden: true}, lowat: 1, remaining: 16384}
	setTLSReceiveMode(&tlsWriteBatchConn{Conn: tls.Server(ws, &tls.Config{})}, false)
	setTLSReceiveMode(ws, true) // mode is chosen once at Upgrade
	if n, err := ws.Read(make([]byte, 1)); n != 1 || err != nil || ws.mode.Load() != tlsReceivePassthrough {
		t.Fatal("WSS did not preserve the ordinary read path", n, err)
	}
	if ws.remaining != 16384 {
		t.Fatal("passthrough parsed ciphertext")
	}
	plain = &receiveBytesConn{data: bytes.NewReader([]byte{9})}
	tcp := &tlsReceiveConn{Conn: plain, raw: receiveInvalidFD{}, lowat: 1, remaining: 2}
	setTLSReceiveMode(tls.Server(tcp, &tls.Config{}), true)
	if n, err := tcp.Read(make([]byte, 2)); n != 1 || err != nil || !tcp.disabled || tcp.raw != nil {
		t.Fatal("unavailable optimization did not fall back safely", n, err)
	}
	// If lowering an already-raised threshold fails, report the error instead
	// of silently leaving short records waiting for future traffic.
	plain = &receiveBytesConn{data: bytes.NewReader([]byte{9})}
	tcp = &tlsReceiveConn{Conn: plain, raw: receiveInvalidFD{}, lowat: 4096}
	setTLSReceiveMode(tcp, true)
	if n, err := tcp.Read(make([]byte, 1)); n != 0 || err != syscall.EBADF || plain.data.Len() != 1 {
		t.Fatal("failed threshold restore was hidden", n, err)
	}
}

func TestTLSReceiveBoundariesNeverRequireFutureRecord(t *testing.T) {
	for _, chunk := range []int{1, 3, 5, 32, 512, 8192, 32768} {
		c := &tlsReceiveConn{}
		large := append([]byte{23, 3, 3, 0x40, 0}, bytes.Repeat([]byte{7}, 16384)...)
		small := []byte{23, 3, 3, 0, 1, 9}
		stream := append(append(append([]byte{}, large...), small...), large...)
		for at := 0; at < len(stream); {
			end := min(at+chunk, len(stream))
			c.observe(stream[at:end])
			at = end
		}
		if c.disabled || c.remaining != 0 || c.headerBytes != 0 {
			t.Fatal("lost record boundary", chunk, c.remaining, c.headerBytes)
		}
		c.observe(large[:5])
		if c.remaining != 16384 {
			t.Fatal("body length unknown")
		}
		c.observe(large[5:])
		c.observe(small)
		if c.remaining != 0 || c.headerBytes != 0 {
			t.Fatal("short message requires another record")
		}
	}
	for _, invalid := range [][]byte{{0x80, 1, 0, 0, 1}, {23, 3, 3, 0xff, 0xff}} {
		c := &tlsReceiveConn{}
		c.observe(invalid)
		if !c.disabled {
			t.Fatal("invalid framing enabled wait threshold")
		}
	}
}
