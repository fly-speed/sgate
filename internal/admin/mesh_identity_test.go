package admin

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestMeshIdentityNewCAAndCSR(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old := filepath.Join(dir, "old.pem")
	os.WriteFile(old, []byte("unchanged"), 0600)
	first, err := createMeshIdentity(dir, "server-d", "new-ca", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(first.Files["vpn-mesh-cert"].Path, first.Files["vpn-mesh-key"].Path)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "server-d" || !leaf.NotAfter.After(now.AddDate(0, 11, 0)) {
		t.Fatal("incorrect node identity or validity")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(first.CAPEM)) {
		t.Fatal("invalid generated trust bundle")
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "server-d", KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{first.CAKeyPath, first.Files["vpn-mesh-key"].Path} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatal("private key permissions", info.Mode())
		}
	}
	publicJSON, _ := json.Marshal(first)
	if bytes.Contains(publicJSON, []byte("BEGIN PRIVATE KEY")) {
		t.Fatal("private key returned to browser")
	}
	second, err := createMeshIdentity(dir, "server-e", "new-ca", []byte(first.CAPEM), now)
	if err != nil {
		t.Fatal(err)
	}
	if first.Files["vpn-mesh-key"].Path == second.Files["vpn-mesh-key"].Path || !bytes.Contains([]byte(second.CAPEM), []byte(first.CAPEM)) {
		t.Fatal("generation overwrote identity or dropped existing trust")
	}
	csr, err := createMeshIdentity(dir, "server-d", "csr", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(csr.CSR))
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil || len(request.DNSNames) != 1 || request.DNSNames[0] != "server-d" {
		t.Fatal("invalid CSR", err)
	}
	keyPEM, _ := os.ReadFile(csr.Files["vpn-mesh-key"].Path)
	privateBlock, _ := pem.Decode(keyPEM)
	private, err := x509.ParsePKCS8PrivateKey(privateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(private.(crypto.Signer).Public())
	csrPub, _ := x509.MarshalPKIXPublicKey(request.PublicKey)
	if !bytes.Equal(pub, csrPub) || filepath.Dir(csr.Files["vpn-mesh-cert"].Path) != filepath.Dir(csr.Files["vpn-mesh-key"].Path) || csr.CAPEM != "" || csr.CAKeyPath != "" {
		t.Fatal("CSR key mismatch or unexpected certificate/CA")
	}
	before, _ := os.ReadFile(old)
	if string(before) != "unchanged" {
		t.Fatal("existing certificate overwritten")
	}
}

func TestMeshIdentityRejectsInvalidInputWithoutPartialFiles(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"", "../server-d", "Server D", "a\x00b"} {
		if _, err := createMeshIdentity(dir, id, "new-ca", nil, time.Now()); err == nil {
			t.Fatal("invalid identity accepted")
		}
	}
	if _, err := createMeshIdentity(dir, "node", "invalid", nil, time.Now()); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if _, err := createMeshIdentity(dir, "node", "new-ca", []byte("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----"), time.Now()); err == nil {
		t.Fatal("private material accepted as public trust")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal("invalid generation left partial credentials")
	}
}

func TestMeshIdentityAPIRequiresSessionCSRFAndConfigRevision(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	content, err := os.ReadFile(h.view.AppConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"node_id": "server-d", "mode": "new-ca", "revision": h.configRevision(content)}
	if w := request(h, "POST", "/api/vpn-mesh-identity", input, nil, "", ""); w.Code != 401 {
		t.Fatal("unauthenticated generation", w.Code)
	}
	if w := request(h, "POST", "/api/vpn-mesh-identity", input, cookie, "bad", ""); w.Code != 403 {
		t.Fatal("CSRF bypass", w.Code)
	}
	input["revision"] = "stale"
	if w := request(h, "POST", "/api/vpn-mesh-identity", input, cookie, csrf, ""); w.Code != 409 {
		t.Fatal("stale generation", w.Code)
	}
	input["revision"] = h.configRevision(content)
	w := request(h, "POST", "/api/vpn-mesh-identity", input, cookie, csrf, "")
	if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("BEGIN PRIVATE KEY")) {
		t.Fatal(w.Code, w.Body.String())
	}
	var result meshIdentityResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	for field, file := range result.Files {
		if h.vpnDraftFiles[file.Path] != field {
			t.Fatal("generated file not registered for draft uploads")
		}
	}
	after, _ := os.ReadFile(h.view.AppConfigPath)
	if !bytes.Equal(content, after) {
		t.Fatal("generation changed applied configuration")
	}
	input["mode"] = "csr"
	w = request(h, "POST", "/api/vpn-mesh-identity", input, cookie, csrf, "")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("CERTIFICATE REQUEST")) || bytes.Contains(w.Body.Bytes(), []byte("BEGIN PRIVATE KEY")) {
		t.Fatal("CSR response", w.Code)
	}
	var pending meshIdentityResult
	if err := json.Unmarshal(w.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	oldPath := result.Files["vpn-mesh-cert"].Path
	oldCertificate, _ := os.ReadFile(oldPath)
	h.view.ServerVPNFilePaths = func() (map[string]string, error) {
		return map[string]string{"vpn-mesh-cert": oldPath}, nil
	}
	// Certificate parsing and draft upload must work even with an existing
	// configured identity. Matching the CSR key is checked when applying.
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{
		"field": "vpn-mesh-cert", "path": pending.Files["vpn-mesh-cert"].Path,
		"revision": "", "create": true, "content": string(oldCertificate),
	}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal("CSR certificate upload", w.Code, w.Body.String())
	}
	unchanged, _ := os.ReadFile(oldPath)
	if !bytes.Equal(unchanged, oldCertificate) {
		t.Fatal("CSR upload overwrote the configured identity")
	}
	h.view.Role = "client"
	if w := request(h, "POST", "/api/vpn-mesh-identity", input, cookie, csrf, ""); w.Code != 404 {
		t.Fatal("client generated mesh identity", w.Code)
	}
}

func TestMeshIdentitySharedAuthority(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	authority, err := createMeshIdentity(dir, "authority-seed", "new-ca", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(authority.CAKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	issued, err := issueMeshIdentity(dir, "server-d", []byte(authority.CAPEM), key, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(issued.Files["vpn-mesh-cert"].Path, issued.Files["vpn-mesh-key"].Path)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(authority.CAPEM))
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "server-d", KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			t.Fatal(err)
		}
	}
	if issued.Mode != "existing-ca" || issued.CSR != "" || issued.CAKeyPath != "" {
		t.Fatal("unexpected authority response")
	}
	for _, when := range []time.Time{now.AddDate(11, 0, 0), now.AddDate(-1, 0, 0)} {
		if _, err := issueMeshIdentity(dir, "server-d", []byte(authority.CAPEM), key, when); err == nil {
			t.Fatal("expired/future CA accepted")
		}
	}
	wrongKey, _ := os.ReadFile(authority.Files["vpn-mesh-key"].Path)
	if _, err := issueMeshIdentity(dir, "server-d", []byte(authority.CAPEM), wrongKey, now); err == nil {
		t.Fatal("mismatched CA key accepted")
	}
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	content, _ := os.ReadFile(h.view.AppConfigPath)
	input := map[string]any{"node_id": "server-e", "mode": "existing-ca", "revision": h.configRevision(content)}
	if w := request(h, "POST", "/api/vpn-mesh-identity", input, cookie, csrf, ""); w.Code != 400 {
		t.Fatal("missing authority", w.Code)
	}
	authorityDir := filepath.Join(filepath.Dir(h.view.AppConfigPath), "mesh-authority")
	os.Mkdir(authorityDir, 0700)
	os.WriteFile(filepath.Join(authorityDir, "ca.pem"), []byte(authority.CAPEM), 0644)
	os.WriteFile(filepath.Join(authorityDir, "ca.key"), key, 0600)
	w := request(h, "POST", "/api/vpn-mesh-identity", input, cookie, csrf, "")
	if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("BEGIN PRIVATE KEY")) {
		t.Fatal("shared authority API", w.Code)
	}
}
