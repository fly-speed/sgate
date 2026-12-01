package vpn

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestPeerDataTLSPinsBothIdentities(t *testing.T) {
	a, ak, e := peerCertificate()
	if e != nil {
		t.Fatal(e)
	}
	b, bk, e := peerCertificate()
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"valid", "bad-server", "bad-client"} {
		t.Run(kind, func(t *testing.T) {
			clientPin, serverPin := bk, ak
			if kind == "bad-server" {
				clientPin = ak
			}
			if kind == "bad-client" {
				serverPin = bk
			}
			x, y := net.Pipe()
			defer x.Close()
			defer y.Close()
			client := tls.Client(x, peerDataTLS(a, clientPin, true))
			server := tls.Server(y, peerDataTLS(b, serverPin, false))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(ctx) }()
			ce := client.HandshakeContext(ctx)
			se := <-done
			if kind == "valid" && (ce != nil || se != nil) {
				t.Fatal(ce, se)
			}
			if kind != "valid" && ce == nil && se == nil {
				t.Fatal("untrusted identity accepted")
			}
		})
	}
}
