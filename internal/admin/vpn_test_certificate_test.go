package admin

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestVPNTestCertificateWizard(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	config, err := os.ReadFile(h.view.AppConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	input := map[string]string{"revision": h.configRevision(config), "host": "vpn.example.com", "expires": expires.Format(time.RFC3339)}
	post := func(status int, session *http.Cookie, token string) map[string]vpnServerFile {
		t.Helper()
		w := request(h, "POST", "/api/vpn-test-certificate", input, session, token, "")
		if w.Code != status || bytes.Contains(w.Body.Bytes(), []byte("PRIVATE KEY")) {
			t.Fatalf("unexpected certificate response status %d", w.Code)
		}
		var result struct{ Files map[string]vpnServerFile }
		if status == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result.Files
	}
	post(401, nil, "")
	post(403, cookie, "bad")
	h.view.Role = "client"
	post(404, cookie, csrf)
	h.view.Role = "server"
	input["revision"] = "stale"
	post(409, cookie, csrf)
	input["revision"] = h.configRevision(config)
	input["expires"] = time.Now().Add(-time.Hour).Format(time.RFC3339)
	post(400, cookie, csrf)
	input["expires"] = expires.Format(time.RFC3339)
	for _, bad := range []string{"", "*.example.com", "0.0.0.0", "999.0.0.1", "::", "https://vpn.example.com", "a..b", "example.com:8444", "../../test"} {
		input["host"] = bad
		post(400, cookie, csrf)
	}
	var previous tls.Certificate
	for _, host := range []string{"203.0.113.1", "vpn.example.com", "2001:db8::1"} {
		input["host"] = host
		files := post(200, cookie, csrf)
		for _, field := range []string{"vpn-tls-cert", "vpn-tls-key"} {
			f := files[field]
			if f.Revision == "" || vpnServerFileRevision(f.Path) != f.Revision || h.vpnDraftFiles[f.Path] != field {
				t.Fatal("missing draft", field)
			}
			info, err := os.Stat(f.Path)
			if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
				t.Fatal("unprotected file", field)
			}
		}
		pair, err := tls.LoadX509KeyPair(files["vpn-tls-cert"].Path, files["vpn-tls-key"].Path)
		if err != nil {
			t.Fatal(err)
		}
		if len(previous.Certificate) > 0 && bytes.Equal(previous.Certificate[0], pair.Certificate[0]) {
			t.Fatal("certificate reused")
		}
		previous = pair
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || cert.IsCA || !cert.NotAfter.Equal(expires) || cert.VerifyHostname("wrong.example") == nil {
			t.Fatal("invalid certificate")
		}
		if _, err := (vpnBundleData{Server: "quic://" + net.JoinHostPort(host, "8444") + "/vpn", Leaf: cert.Raw}).validate(); err != nil {
			t.Fatal("bundle validation", err)
		}
	}
	if got, err := os.ReadFile(h.view.AppConfigPath); err != nil || !bytes.Equal(config, got) {
		t.Fatal("config changed")
	}
}
