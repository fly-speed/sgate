package vpn

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestVPNPinnedServerCertificate(t *testing.T) {
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	serverTLS := seed.TLS.Clone()
	serverTLS.NextProtos = []string{Protocol}
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sum := sha256.Sum256(seed.Certificate().Raw)
	addr := seed.Listener.Addr().String()
	for _, endpoint := range []string{"tcp://" + addr, "wss://" + addr + "/vpn", "quic://" + listener.Addr().String()} {
		fp, content, err := FetchServerCertificate(ctx, endpoint)
		if err != nil || fp != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s fingerprint: %v", endpoint, err)
		}
		data, err := PinnedServerPEM([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		conf := &tls.Config{MinVersion: tls.VersionTLS13}
		if !installVPNTrust(conf, x509.NewCertPool(), data) {
			t.Fatal("pin import failed")
		}
		c, err := tls.Dial("tcp", addr, conf)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("replacement")}}}) == nil {
			t.Fatal("accepted replacement")
		}
	}
	if checkPinnedLeaf(seed.Certificate(), "wrong.invalid") == nil {
		t.Fatal("accepted hostname mismatch")
	}
	if _, _, err := FetchServerCertificate(ctx, "udp://"+addr); err == nil {
		t.Fatal("accepted raw UDP")
	}
}
