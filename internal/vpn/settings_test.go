package vpn

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sgate/internal/cli"
)

func integratedSettings(t *testing.T) *flag.FlagSet {
	t.Helper()
	fs := flag.NewFlagSet("vpn", flag.ContinueOnError)
	RegisterFlags(fs, "client")
	key := filepath.Join(t.TempDir(), "key")
	if e := os.WriteFile(key, []byte(strings.Repeat("01", 32)), 0600); e != nil {
		t.Fatal(e)
	}
	fs.String("key-file", key, "")
	fs.String("tls-ca", "", "")
	fs.Set("vpn-server", "quic://vpn.invalid:8444/vpn")
	return fs
}
func TestIntegratedVPNPrepareIsOfflineAndValidatesBeforeTUN(t *testing.T) {
	fs := integratedSettings(t)
	p, e := Prepare("client", fs)
	if e != nil || p != nil {
		t.Fatal("disabled changed behavior", p, e)
	}
	fs.Set("vpn-mode", "only")
	p, e = Prepare("client", fs)
	if e != nil {
		t.Fatal("must not resolve .invalid hostname", e)
	}
	if p.Mode != "only" || p.Config.TLS.ServerName != "vpn.invalid" || !p.Manage || p.Config.MTU != 1280 {
		t.Fatal(p)
	}
	first := p.Fingerprint
	fs.Set("vpn-mtu", "1200")
	p, e = Prepare("client", fs)
	if e != nil || first == p.Fingerprint {
		t.Fatal("change not detected", e)
	}
	for _, change := range [][2]string{{"vpn-server", "ws://example.com:443/vpn"}, {"vpn-server", "quic://user:password@example.com:443/vpn"}, {"vpn-server", "quic://example.com:0/vpn"}, {"vpn-network", "10.77.0.2/24"}, {"vpn-mtu", "1501"}, {"vpn-dns", "::1"}, {"vpn-routes", "::/0"}} {
		f := integratedSettings(t)
		f.Set("vpn-mode", "both")
		f.Set(change[0], change[1])
		if _, e := Prepare("client", f); e == nil {
			t.Fatal("invalid settings accepted", change[0])
		}
	}
}

func TestIntegratedVPNQuotedEmptyKeyFileUsesSharedKey(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	fs.Set("vpn-key-file", "''")
	if _, err := Prepare("client", fs); err != nil {
		t.Fatal(err)
	}
}

func TestIntegratedUDPP2PLoadsCAWithPrimarySkipVerify(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	fs.Set("vpn-server", "udp://vpn.invalid:8445/vpn")
	path := filepath.Join(t.TempDir(), "p2p-ca.pem")
	fs.Set("vpn-tls-ca", path)
	if _, err := Prepare("client", fs); err != nil {
		t.Fatal("relay-only UDP must retain its CA-independent behavior:", err)
	}
	fs.Set("vpn-peer-mode", "auto")
	if _, err := Prepare("client", fs); err == nil {
		t.Fatal("UDP P2P ignored missing CA with default primary skip-verify")
	}
	if err := os.WriteFile(path, []byte("invalid PEM"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare("client", fs); err == nil {
		t.Fatal("UDP P2P accepted malformed CA")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(99), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	if p.Config.Transport != "udp" || p.Config.TLS.RootCAs == nil || !p.Config.skipCertificateVerification {
		t.Fatal("UDP P2P trust not loaded independently of the primary skip flag")
	}
	if normalized, err := p.Config.normalized(false); err != nil || normalized.TLS.InsecureSkipVerify {
		t.Fatal("UDP auxiliary control certificate verification disabled:", err)
	}
}

func TestIntegratedVPNDefaultsSkipCertificatesAndAllowsExplicitVerification(t *testing.T) {
	for _, transport := range []string{"quic", "tcp", "wss", "udp"} {
		t.Run(transport, func(t *testing.T) {
			fs := integratedSettings(t)
			fs.Set("vpn-mode", "only")
			fs.Set("vpn-server", transport+"://vpn.invalid:8444/vpn")
			fs.Set("vpn-tls-ca", filepath.Join(t.TempDir(), "missing.pem"))
			defaults, err := Prepare("client", fs)
			if err != nil {
				t.Fatal("default unexpectedly loaded CA", err)
			}
			config, err := defaults.Config.normalized(false)
			if err != nil || config.TLS.InsecureSkipVerify != (transport != "udp") {
				t.Fatal("default did not skip certificate verification or affected UDP", err)
			}

			fs.Set("vpn-tls-skip-verify", "false")
			if _, err := Prepare("client", fs); transport != "udp" && err == nil {
				t.Fatal("explicit verification accepted a missing CA")
			}
			fs.Set("vpn-tls-ca", "")
			strict, err := Prepare("client", fs)
			if err != nil {
				t.Fatal(err)
			}
			config, err = strict.Config.normalized(false)
			if err != nil || config.TLS.InsecureSkipVerify {
				t.Fatal("explicit certificate verification was not enabled", err)
			}
			if transport != "udp" && defaults.Fingerprint == strict.Fingerprint {
				t.Fatal("verification change did not change VPN connection identity")
			}
		})
	}
}

func TestVPNNoiseSettingsAndLimits(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "both")
	fs.Set("vpn-noise-rate", "32K")
	p, e := Prepare("client", fs)
	if e != nil {
		t.Fatal(e)
	}
	if p.Config.Noise.Rate != 32768 || !p.Config.Noise.Traffic || !p.Config.Noise.Idle {
		t.Fatal(p.Config.Noise)
	}
	fs.Set("vpn-noise-rate", "11M")
	if _, e = Prepare("client", fs); e == nil {
		t.Fatal("unbounded noise rate")
	}
	fs.Set("vpn-noise-rate", "1K")
	fs.Set("vpn-noise-idle-after", "-1s")
	if _, e = Prepare("client", fs); e == nil {
		t.Fatal("negative idle threshold accepted")
	}
}

func TestVPNQueueExpiryIsOptInForOldConfigurations(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	p, err := Prepare("client", fs)
	if err != nil || p.Config.QueueMaxAge != 0 {
		t.Fatal("missing setting enabled age expiry", p, err)
	}
	before := p.Fingerprint
	fs.Set("vpn-queue-max-age", "250ms")
	p, err = Prepare("client", fs)
	if err != nil || p.Config.QueueMaxAge.String() != "250ms" || p.Fingerprint != before {
		t.Fatal("live queue age changed static VPN identity", p, err)
	}
	for _, value := range []string{"-1ms", "61s"} {
		fs.Set("vpn-queue-max-age", value)
		if _, err := Prepare("client", fs); err == nil {
			t.Fatal("invalid queue age accepted", value)
		}
	}
}

func TestIntegratedVPNTransportSelectionAndFingerprint(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	var previous string
	for _, scheme := range []string{"quic", "tcp", "wss"} {
		fs.Set("vpn-server", scheme+"://vpn.invalid:443/vpn")
		p, err := Prepare("client", fs)
		if err != nil {
			t.Fatal(scheme, err)
		}
		if p.Config.Transport != scheme || p.Config.Host != "vpn.invalid:443" || p.Config.TLS.ServerName != "vpn.invalid" || p.Fingerprint == previous {
			t.Fatal(scheme, p)
		}
		previous = p.Fingerprint
	}
}

func TestVPNServerCandidateMatchesFreshFingerprintWithoutChangingAppliedNetwork(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "both")
	applied, err := Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	address := "wss://vpn-next.invalid:443/vpn"
	candidate, err := applied.WithServerURL(address)
	if err != nil {
		t.Fatal(err)
	}
	fs.Set("vpn-server", address)
	fresh, err := Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Fingerprint != fresh.Fingerprint || candidate.Config.TLS.ServerName != "vpn-next.invalid" || applied.Config.TLS.ServerName != "vpn.invalid" || candidate.Network.MTU != applied.Network.MTU {
		t.Fatal("endpoint candidate changed unrelated settings or identity")
	}
}

func TestServerParameterPreflightChecksFilesBeforeAccountStep(t *testing.T) {
	dir := t.TempDir()
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	RegisterFlags(fs, "server")
	fs.String("key-file", filepath.Join(dir, "shared.key"), "")
	fs.String("tls-cert", "", "")
	fs.String("tls-key", "", "")
	os.WriteFile(filepath.Join(dir, "shared.key"), []byte(strings.Repeat("ab", 32)), 0600)
	fs.Set("vpn-mode", "both")
	fs.Set("vpn-require-account", "true")
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	fs.Set("vpn-tls-cert", certPath)
	fs.Set("vpn-tls-key", keyPath)
	checkBad := func() {
		t.Helper()
		err := ValidateServerParameters(fs)
		var invalid *ValidationError
		if !errors.As(err, &invalid) || len(invalid.Fields) == 0 || invalid.Fields[len(invalid.Fields)-1] != "vpn-tls-key" {
			t.Fatalf("expected pair error: %v", err)
		}
	}
	checkBad()
	os.WriteFile(certPath, []byte("bad pem"), 0600)
	os.WriteFile(keyPath, []byte("bad pem"), 0600)
	checkBad()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	raw, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600)
	if err := ValidateServerParameters(fs); err != nil {
		t.Fatal("account must be deferred to step 2", err)
	}
	if prepared, err := Prepare("server", fs); err != nil || !prepared.Config.RequireAccount || prepared.Config.VerifyAccount == nil || prepared.Config.VerifyAccount("alice", nil, nil) {
		t.Fatal("full validation must permit deferred accounts without admitting clients", err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ = x509.MarshalPKCS8PrivateKey(other)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600)
	checkBad()
	raw, _ = x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600)
	cert.NotAfter = time.Now().Add(-time.Minute)
	der, _ = x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	if err := ValidateServerParameters(fs); err == nil || !strings.Contains(err.Error(), "过期") {
		t.Fatalf("expired certificate accepted: %v", err)
	}
}

func TestMeshSwitchRequiresExplicitEnable(t *testing.T) {
	for _, tc := range []struct {
		name, id, setting string
		want              bool
	}{
		{"default", "", "", false}, {"id only", "node-a", "", false},
		{"disabled", "node-a", "false", false}, {"enabled", "node-a", "true", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("server", flag.ContinueOnError)
			RegisterFlags(fs, "server")
			fs.Set("vpn-mesh-node-id", tc.id)
			if tc.setting != "" {
				fs.Set("vpn-mesh-enabled", tc.setting)
			}
			if MeshEnabled(fs) != tc.want {
				t.Fatalf("mesh enabled = %v", MeshEnabled(fs))
			}
		})
	}
}

func TestMeshSwitchDisabledSkipsFilesAndEnabledRequiresIdentity(t *testing.T) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	RegisterFlags(fs, "server")
	key := filepath.Join(t.TempDir(), "shared.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	fs.String("key-file", key, "")
	fs.Set("vpn-mode", "only")
	fs.Set("vpn-quic-listen", "")
	fs.Set("vpn-peer-listen", "") // This test uses certificate-free raw UDP only.
	fs.Set("vpn-udp-listen", "127.0.0.1:8445")
	fs.Set("vpn-mesh-node-id", "node-a")
	fs.Set("vpn-mesh-members-file", filepath.Join(t.TempDir(), "missing.json"))
	fs.Set("vpn-mesh-enabled", "false")
	p, err := Prepare("server", fs)
	if err != nil || p.Config.Mesh != nil {
		t.Fatalf("disabled mesh loaded files: %v", err)
	}
	fs.Set("vpn-mesh-enabled", "true")
	if _, err = Prepare("server", fs); err == nil {
		t.Fatal("enabled mesh ignored missing members file")
	}
	fs.Set("vpn-mesh-node-id", "")
	_, err = Prepare("server", fs)
	var invalid *ValidationError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "节点 ID") {
		t.Fatalf("missing identity not reported: %v", err)
	}
	fs.Set("vpn-mesh-enabled", "false")
	if _, err = Prepare("server", fs); err != nil {
		t.Fatal("disabling mesh did not recover", err)
	}
}

func TestMeshSwitchConfigFileAndCommandLinePrecedence(t *testing.T) {
	for _, tc := range []struct {
		file, argument string
		want           bool
	}{
		{"", "", false}, {"vpn-mesh-enabled = false\n", "", false},
		{"vpn-mesh-enabled = true\n", "-vpn-mesh-enabled=false", false},
		{"vpn-mesh-enabled = false\n", "-vpn-mesh-enabled=true", true},
	} {
		fs := flag.NewFlagSet("server", flag.ContinueOnError)
		RegisterFlags(fs, "server")
		path := filepath.Join(t.TempDir(), "server.cf")
		if err := os.WriteFile(path, []byte("vpn-mode = only\nvpn-mesh-node-id = node-a\n"+tc.file), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"-config", path}
		if tc.argument != "" {
			args = append(args, tc.argument)
		}
		if err := cli.Parse(fs, args); err != nil {
			t.Fatal(err)
		}
		if MeshEnabled(fs) != tc.want {
			t.Fatalf("file %q argument %q: enabled = %v", tc.file, tc.argument, MeshEnabled(fs))
		}
	}
}

func TestClientRelayIgnoresPeerFilesButRetainsTLSVerification(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	fs.Set("vpn-server", "quic://vpn.invalid:8444/vpn")
	fs.Set("vpn-tls-skip-verify", "false")
	missing := filepath.Join(t.TempDir(), "missing")
	fs.Set("vpn-ice-servers-file", missing)
	fs.Set("vpn-peer-interface", "absent")
	fs.Set("vpn-ice-policy", "relay")
	p, err := Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	if p.Config.PeerMode != "relay" || p.Config.PeerInterface != "" || p.Config.skipCertificateVerification {
		t.Fatal("unexpected relay settings")
	}
	fs.Set("vpn-peer-mode", "auto")
	if _, err := Prepare("client", fs); err == nil {
		t.Fatal("auto accepted missing ICE settings")
	}
	fs.Set("vpn-peer-mode", "relay")
	fs.Set("vpn-tls-ca", missing)
	if _, err := Prepare("client", fs); err == nil {
		t.Fatal("verified QUIC ignored missing CA")
	}
	fs.Set("vpn-server", "udp://vpn.invalid:8445/vpn")
	if _, err := Prepare("client", fs); err != nil {
		t.Fatal(err)
	}
}

func TestPeerSkipVerifyIsExplicitAndScoped(t *testing.T) {
	for _, transport := range []string{"udp", "quic", "tcp", "wss"} {
		t.Run(transport, func(t *testing.T) {
			fs := integratedSettings(t)
			fs.Set("vpn-mode", "only")
			fs.Set("vpn-server", transport+"://vpn.invalid:8444/vpn")
			fs.Set("vpn-peer-mode", "auto")
			fs.Set("vpn-tls-skip-verify", "false")
			fs.Set("vpn-tls-ca", filepath.Join(t.TempDir(), "missing.pem"))
			if _, err := Prepare("client", fs); err == nil {
				t.Fatal("default did not check trust")
			}
			fs.Set("vpn-peer-skip-verify", "true")
			p, err := Prepare("client", fs)
			if err != nil {
				t.Fatal(err)
			}
			c, err := p.Config.normalized(false)
			if err != nil || !c.skipPeerServerVerification || c.TLS.InsecureSkipVerify != (transport != "udp") {
				t.Fatal("incorrect verification policy", err)
			}
			fs.Set("vpn-peer-mode", "relay")
			fs.Set("vpn-tls-ca", "")
			p, err = Prepare("client", fs)
			if err != nil {
				t.Fatal(err)
			}
			c, err = p.Config.normalized(false)
			if err != nil || c.skipPeerServerVerification || c.TLS.InsecureSkipVerify {
				t.Fatal("P2P exception leaked into relay", err)
			}
		})
	}
}
