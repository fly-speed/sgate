//go:build linux

package vpn

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTLSReceiveLargeThenSmallWithoutFutureRecord(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			fixture := httptest.NewTLSServer(http.NotFoundHandler())
			config := fixture.TLS.Clone()
			pool := testCertificatePool(fixture.Certificate())
			fixture.Close()
			config.MinVersion = version
			config.MaxVersion = version
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener := tls.NewListener(newTLSReceiveListener(raw), config)
			defer listener.Close()
			sizes := []int{16384, 1, 3, 32768, 1}
			done := make(chan error, 1)
			go func() {
				c, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer c.Close()
				setTLSReceiveMode(c, true)
				c.SetDeadline(time.Now().Add(5 * time.Second))
				for _, size := range sizes {
					p := make([]byte, size)
					if _, err = io.ReadFull(c, p); err != nil {
						done <- err
						return
					}
					if !bytes.Equal(p, bytes.Repeat([]byte{42}, size)) {
						done <- fmt.Errorf("payload mismatch")
						return
					}
					if _, err = c.Write([]byte{1}); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			c, err := tls.Dial("tcp", raw.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: version, MaxVersion: version, DynamicRecordSizingDisabled: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			for _, size := range sizes {
				if _, err = c.Write(bytes.Repeat([]byte{42}, size)); err != nil {
					t.Fatal(err)
				}
				ack := make([]byte, 1)
				if _, err = io.ReadFull(c, ack); err != nil {
					t.Fatal("small response waited for a future record", size, err)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
