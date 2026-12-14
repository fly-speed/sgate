package vpn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"

	"github.com/quic-go/quic-go"
)

const pinHeader = "# sgate VPN pinned leaf v1\n"

// FetchServerCertificate performs only a TLS handshake, without sending VPN
// credentials. The caller must independently confirm the displayed fingerprint.
func FetchServerCertificate(ctx context.Context, server string) (string, string, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
	p := &Prepared{}
	p.Config.TLS = t
	if err := setServerURL(p, server); err != nil {
		return "", "", err
	}
	var state tls.ConnectionState
	switch p.Config.Transport {
	case "quic":
		t.NextProtos = []string{Protocol}
		q, err := quic.DialAddr(ctx, p.Config.Address, t, quicConfig())
		if err != nil {
			return "", "", err
		}
		state = q.ConnectionState().TLS
		q.CloseWithError(0, "")
	case "tcp", "wss":
		t.NextProtos = []string{"http/1.1"}
		d := tls.Dialer{Config: t}
		c, err := d.DialContext(ctx, "tcp", p.Config.Address)
		if err != nil {
			return "", "", err
		}
		state = c.(*tls.Conn).ConnectionState()
		c.Close()
	default:
		return "", "", errors.New("UDP has no TLS certificate")
	}
	leaf := state.PeerCertificates[0]
	if err := checkPinnedLeaf(leaf, p.Host); err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:]), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})), nil
}

func checkPinnedLeaf(cert *x509.Certificate, host string) error {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	_, err := cert.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, CurrentTime: time.Now()})
	return err
}

func PinnedServerPEM(data []byte) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, err
	}
	return append([]byte(pinHeader), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...), nil
}

func installVPNTrust(t *tls.Config, roots *x509.CertPool, data []byte) bool {
	if !bytes.HasPrefix(data, []byte(pinHeader)) {
		return roots.AppendCertsFromPEM(data)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	// Keep the standard hostname, validity and server-auth checks, but accept
	// only this exact leaf, even if a replacement has a valid public chain.
	t.RootCAs = x509.NewCertPool()
	t.RootCAs.AddCert(cert)
	t.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || !cert.Equal(state.PeerCertificates[0]) {
			return errors.New("VPN server certificate fingerprint changed")
		}
		return nil
	}
	return true
}
