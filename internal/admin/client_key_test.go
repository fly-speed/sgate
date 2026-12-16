package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientKeyEditingDoesNotExposeSecretAndChecksRevision(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "client"
	cookie, csrf := setupAccount(t, h, cfg)
	path := filepath.Join(t.TempDir(), "sgate.key")
	old, next := strings.Repeat("ab", 32), strings.Repeat("CD", 32)
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	h.view.ClientKeyPath = func() (string, error) { return path, nil }
	get := request(h, "GET", "/api/client-key", nil, cookie, "", "")
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), old) {
		t.Fatal("key metadata failed or exposed secret", get.Code)
	}
	rev := object(t, get)["revision"].(string)
	save := func(revision, key, token string) int {
		w := request(h, "PUT", "/api/client-key", map[string]string{"revision": revision, "key": key}, cookie, token, "")
		if strings.Contains(w.Body.String(), old) || strings.Contains(w.Body.String(), next) {
			t.Fatal("secret exposed")
		}
		return w.Code
	}
	if save(rev, next, "") != 403 || save("stale", next, csrf) != 409 ||
		save(rev, "invalid", csrf) != 400 || save(rev, next, csrf) != 200 || save(rev, old, csrf) != 409 {
		t.Fatal("unexpected save response")
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != strings.ToLower(next)+"\n" || !h.credentialFilesPending {
		t.Fatal("key was not saved or marked pending")
	}
}

func TestVPNClientFileImportStoresPrivateKeyWithoutChangingConfiguration(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	original, err := os.ReadFile(h.view.AppConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("AB", 32)
	importFile := func(kind, content, token string) *httptest.ResponseRecorder {
		return request(h, "POST", "/api/vpn-client-file", map[string]string{"kind": kind, "content": content}, cookie, token, "")
	}
	if importFile("key", key, "").Code != 403 || importFile("key", "invalid", csrf).Code != 400 ||
		importFile("ca", "invalid", csrf).Code != 400 {
		t.Fatal("invalid import was accepted")
	}
	for _, bad := range []string{"[]", "[{}]", "null", "[] []", `[{"urls":["turn:host:8449"]}]`, `[{"urls":["bad"]}]`, strings.Repeat(" ", 65536) + "[]"} {
		if importFile("ice", bad, csrf).Code != 400 {
			t.Fatal("invalid ICE upload accepted")
		}
	}
	ice := `[{"urls":["stun:stun.example.com:3478"]},{"urls":["turn:relay.example.com:8449?transport=udp"],"username":"user","credential":"test-secret"}]`
	if importFile("ice", ice, "").Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	uploaded := importFile("ice", ice, csrf)
	if uploaded.Code != 200 || strings.Contains(uploaded.Body.String(), "test-secret") {
		t.Fatal("ICE upload failed or disclosed credentials")
	}
	icePath := object(t, uploaded)["path"].(string)
	if data, err := os.ReadFile(icePath); err != nil || string(data) != ice {
		t.Fatal("ICE upload mismatch")
	}
	if info, err := os.Stat(icePath); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("insecure ICE file")
	}
	for range 2 {
		w := importFile("key", key+"\n", csrf)
		if w.Code != 200 || strings.Contains(strings.ToLower(w.Body.String()), strings.ToLower(key)) {
			t.Fatalf("import response status %d or secret exposed", w.Code)
		}
		path := object(t, w)["path"].(string)
		if filepath.Dir(path) != filepath.Dir(h.view.AppConfigPath) {
			t.Fatal("key stored outside config directory")
		}
		if content, err := os.ReadFile(path); err != nil || string(content) != strings.ToLower(key)+"\n" {
			t.Fatal("key was not imported")
		}
	}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(h.view.AppConfigPath), "vpn-client-*.key"))
	if err != nil || len(files) != 2 {
		t.Fatal("each import should create its own file", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	w := importFile("ca", ca, csrf)
	if w.Code != 200 {
		t.Fatalf("CA import status %d: %s", w.Code, w.Body.String())
	}
	if content, err := os.ReadFile(object(t, w)["path"].(string)); err != nil || string(content) != ca {
		t.Fatal("CA was not imported")
	}
	if content, err := os.ReadFile(h.view.AppConfigPath); err != nil || string(content) != string(original) {
		t.Fatal("import changed the active configuration")
	}
}

func TestVPNServerFileReplacementUsesCurrentConfiguredPathAndRevision(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	path := filepath.Join(t.TempDir(), "shared.key")
	original, next := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) {
		return map[string]string{"vpn-key-file": path}, nil
	}
	w := request(h, "GET", "/api/vpn-server-files", nil, cookie, "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), original) {
		t.Fatalf("unexpected metadata response: %d", w.Code)
	}
	metadata := object(t, w)["vpn-key-file"].(map[string]any)
	if metadata["path"] != path {
		t.Fatal("wrong path in metadata")
	}
	save := func(field, value, token string) int {
		w := request(h, "PUT", "/api/vpn-server-files", map[string]any{
			"field": field, "revision": metadata["revision"], "content": value,
		}, cookie, token, "")
		if strings.Contains(w.Body.String(), next) {
			t.Fatal("replacement key exposed")
		}
		return w.Code
	}
	if save("vpn-key-file", next, "") != 403 || save("vpn-key-file", "invalid", csrf) != 400 ||
		save("vpn-tls-cert", next, csrf) != 409 || save("vpn-key-file", next, csrf) != 200 ||
		save("vpn-key-file", original, csrf) != 409 {
		t.Fatal("unexpected overwrite response")
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != next+"\n" || !h.credentialFilesPending {
		t.Fatal("key was not replaced or marked pending")
	}
}

func TestVPNServerCertificateImportWithoutExistingFiles(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	original, _ := os.ReadFile(h.view.AppConfigPath)
	paths := map[string]string{"vpn-tls-cert": "", "vpn-tls-key": filepath.Join(t.TempDir(), "missing.key")}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return paths, nil }
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for field, block := range map[string]*pem.Block{
		"vpn-tls-cert": {Type: "CERTIFICATE", Bytes: der},
		"vpn-tls-key":  {Type: "PRIVATE KEY", Bytes: key},
	} {
		content := string(pem.EncodeToMemory(block))
		upload := func(token, value string) *httptest.ResponseRecorder {
			return request(h, "PUT", "/api/vpn-server-files", map[string]any{
				"field": field, "revision": "", "create": true, "content": value,
			}, cookie, token, "")
		}
		if upload("", content).Code != 403 || upload(csrf, "invalid").Code != 400 {
			t.Fatal("invalid import accepted")
		}
		for range 2 {
			w := upload(csrf, content)
			if w.Code != 200 {
				t.Fatalf("import failed: %d %s", w.Code, w.Body.String())
			}
			path := object(t, w)["path"].(string)
			if !filepath.IsAbs(path) || filepath.Dir(path) != filepath.Dir(h.view.AppConfigPath) {
				t.Fatal("wrong import path")
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != content {
				t.Fatal("wrong file content", err)
			}
			info, _ := os.Stat(path)
			if info.Mode().Perm()&0077 != 0 {
				t.Fatal("import must be private")
			}
		}
	}
	after, _ := os.ReadFile(h.view.AppConfigPath)
	if string(after) != string(original) {
		t.Fatal("import changed active configuration")
	}
}

func TestVPNServerCertificateMetadataOnlyDisplaysExistingFiles(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, _ := setupAccount(t, h, cfg)
	dir := t.TempDir()
	existing := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(existing, []byte("certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{"vpn-tls-cert": existing, "vpn-tls-key": filepath.Join(dir, "missing.key")}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return paths, nil }
	check := func(certPath, keyPath string) {
		t.Helper()
		w := request(h, "GET", "/api/vpn-server-files", nil, cookie, "", "")
		if w.Code != 200 {
			t.Fatalf("metadata failed: %d", w.Code)
		}
		view := object(t, w)
		if view["vpn-tls-cert"].(map[string]any)["path"] != certPath || view["vpn-tls-key"].(map[string]any)["path"] != keyPath {
			t.Fatalf("unexpected visible file paths: %v", view)
		}
	}
	check(existing, "")
	if err := os.WriteFile(paths["vpn-tls-key"], []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	check(existing, paths["vpn-tls-key"])
	if err := os.Remove(existing); err != nil {
		t.Fatal(err)
	}
	check("", paths["vpn-tls-key"])
	paths["vpn-tls-key"] = dir
	check("", "")
}

func TestVPNCertificatePreviewAndPin(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "client"
	cookie, csrf := setupAccount(t, h, cfg)
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	input := map[string]string{"server": "tcp://" + seed.Listener.Addr().String() + "/vpn"}
	const endpoint = "/api/vpn-certificate"
	if request(h, "POST", endpoint, input, cookie, "", "").Code != 403 {
		t.Fatal("missing CSRF check")
	}
	before, err := os.ReadFile(h.view.AppConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	w := request(h, "POST", endpoint, input, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	cert := object(t, w)
	if len(cert["fingerprint"].(string)) != 64 {
		t.Fatal("invalid fingerprint")
	}
	w = request(h, "POST", "/api/vpn-client-file", map[string]any{"kind": "pin", "content": cert["content"]}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	data, err := os.ReadFile(object(t, w)["path"].(string))
	if err != nil || !strings.Contains(string(data), cert["content"].(string)) {
		t.Fatal("pin not saved")
	}
	if after, err := os.ReadFile(h.view.AppConfigPath); err != nil || string(before) != string(after) {
		t.Fatal("preview or pin changed running config")
	}
}
