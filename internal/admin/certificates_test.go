package admin

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func decodeCertificateRecord(t *testing.T, w *httptest.ResponseRecorder) certificateRecord {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("record response %d %s", w.Code, w.Body.String())
	}
	var record certificateRecord
	if err := json.Unmarshal(w.Body.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	return record
}
func unzipCertificateTest(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		files[file.Name], err = io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}
func TestCertificateManagerCreateIssueExportImportAndDraft(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	before, _ := os.ReadFile(h.view.AppConfigPath)
	ca := decodeCertificateRecord(t, request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "create-ca", "name": "Organization mesh CA"}, cookie, csrf, ""))
	if ca.Kind != "ca" || !ca.CanSign {
		t.Fatal("missing signing CA")
	}
	node := decodeCertificateRecord(t, request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "issue-node", "id": ca.ID, "node_id": "server-d"}, cookie, csrf, ""))
	if node.NodeID != "server-d" || node.IssuerID != ca.ID {
		t.Fatal("wrong node identity")
	}
	list := request(h, "GET", "/api/vpn-certificates", nil, cookie, "", "")
	if list.Code != 200 || bytes.Contains(list.Body.Bytes(), []byte("PRIVATE KEY")) || bytes.Contains(list.Body.Bytes(), []byte("CERTIFICATE-----")) {
		t.Fatal("metadata exposed PEM")
	}
	archive := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "export-node", "id": node.ID}, cookie, csrf, "")
	if archive.Code != 200 || archive.Header().Get("Content-Type") != "application/zip" || !strings.Contains(archive.Header().Get("Content-Disposition"), "sgate-mesh-node-server-d.zip") || archive.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("node download", archive.Code, archive.Header())
	}
	files := unzipCertificateTest(t, archive.Body.Bytes())
	if len(files) != 4 || len(files["node.key"]) == 0 || len(files["ca.key"]) != 0 {
		t.Fatal("incorrect node archive separation")
	}
	if _, _, _, err := readNodeCertificateArchive(archive.Body.Bytes(), time.Now()); err != nil {
		t.Fatal(err)
	}
	backup := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "export-ca", "id": ca.ID}, cookie, csrf, "")
	if backup.Code != 200 {
		t.Fatal("CA backup", backup.Code)
	}
	backupFiles := unzipCertificateTest(t, backup.Body.Bytes())
	if len(backupFiles) != 2 || len(backupFiles["ca.key"]) == 0 {
		t.Fatal("CA backup incomplete")
	}
	imported := decodeCertificateRecord(t, request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "import-node", "archive": base64.StdEncoding.EncodeToString(archive.Body.Bytes())}, cookie, csrf, ""))
	if imported.NodeID != "server-d" || imported.ID == node.ID {
		t.Fatal("import should create a separate record")
	}
	bad := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "use-node", "id": imported.ID, "revision": "stale"}, cookie, csrf, "")
	if bad.Code != 409 {
		t.Fatal("stale draft accepted", bad.Code)
	}
	use := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "use-node", "id": imported.ID, "revision": h.configRevision(before)}, cookie, csrf, "")
	if use.Code != 200 || bytes.Contains(use.Body.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatal("draft adoption", use.Code)
	}
	var result meshIdentityResult
	json.Unmarshal(use.Body.Bytes(), &result)
	if result.NodeID != "server-d" || len(result.Files) != 3 {
		t.Fatal("wrong draft")
	}
	for field, file := range result.Files {
		if h.vpnDraftFiles[file.Path] != field {
			t.Fatal("draft file not registered")
		}
	}
	after, _ := os.ReadFile(h.view.AppConfigPath)
	if !bytes.Equal(before, after) {
		t.Fatal("certificate operations changed config")
	}
	// Records survive a Handler restart and contain no secret PEM.
	second, err := New(cfg, h.view)
	if err != nil {
		t.Fatal(err)
	}
	w := request(second, "GET", "/api/vpn-certificates", nil, cookie, "", "")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(imported.ID)) {
		t.Fatal("records lost after restart", w.Code)
	}
	for _, record := range []certificateRecord{ca, node, imported} {
		_, dir, err := loadCertificateRecord(filepath.Dir(h.view.AppConfigPath), record.ID)
		if err != nil {
			t.Fatal(err)
		}
		info, _ := os.Stat(dir)
		if info.Mode().Perm() != 0700 {
			t.Fatal("directory permission", info.Mode())
		}
		name := "node.key"
		if record.Kind == "ca" {
			name = "ca.key"
		}
		info, _ = os.Stat(filepath.Join(dir, name))
		if info.Mode().Perm() != 0600 {
			t.Fatal("private key permission", info.Mode())
		}
	}
}

func TestCertificateManagerAuthenticationAndInputBoundaries(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	for _, method := range []string{"GET", "POST"} {
		if w := request(h, method, "/api/vpn-certificates", map[string]any{"action": "export-ca", "id": "installed"}, nil, "", ""); w.Code != 401 {
			t.Fatal("unauthenticated access", w.Code)
		}
	}
	if w := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "create-ca", "name": "test"}, cookie, "bad", ""); w.Code != 403 {
		t.Fatal("CSRF bypass", w.Code)
	}
	for _, name := range []string{"", "a\nlog-forgery", strings.Repeat("a", 81)} {
		if w := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "create-ca", "name": name}, cookie, csrf, ""); w.Code != 400 {
			t.Fatal("invalid CA name", w.Code)
		}
	}
	for _, id := range []string{"../mesh-authority", "/etc", "ca-../", "installed/../../etc"} {
		if w := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "export-ca", "id": id}, cookie, csrf, ""); w.Code != 404 {
			t.Fatal("path traversal", w.Code)
		}
	}
	if w := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "import-node", "archive": "invalid base64"}, cookie, csrf, ""); w.Code != 400 {
		t.Fatal("bad archive accepted", w.Code)
	}
	// Do not follow a substituted store directory.
	base := filepath.Dir(h.view.AppConfigPath)
	root := filepath.Join(base, "mesh-certificates")
	os.RemoveAll(root)
	other := t.TempDir()
	os.Symlink(other, root)
	if w := request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "create-ca", "name": "test"}, cookie, csrf, ""); w.Code != 500 {
		t.Fatal("store symlink followed", w.Code)
	}
	entries, _ := os.ReadDir(other)
	if len(entries) != 0 {
		t.Fatal("wrote through store symlink")
	}
	h.view.Role = "client"
	if w := request(h, "GET", "/api/vpn-certificates", nil, cookie, "", ""); w.Code != 404 {
		t.Fatal("client manager exposed", w.Code)
	}
}

func TestNodeCertificateArchiveRejectsTamperingAndOversize(t *testing.T) {
	root := t.TempDir()
	identity, err := createMeshIdentity(root, "server-d", "new-ca", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(identity.Files["vpn-mesh-ca"].Path)
	cert, _ := os.ReadFile(identity.Files["vpn-mesh-cert"].Path)
	key, _ := os.ReadFile(identity.Files["vpn-mesh-key"].Path)
	manifest, _ := json.Marshal(nodeCertificateManifest{Version: 1, Kind: "sgate-mesh-node", NodeID: "server-d"})
	files := map[string][]byte{"ca.pem": ca, "node.pem": cert, "node.key": key, "manifest.json": manifest}
	cases := map[string]func(map[string][]byte){
		"traversal":      func(m map[string][]byte) { m["../node.key"] = m["node.key"]; delete(m, "node.key") },
		"CA private key": func(m map[string][]byte) { m["ca.key"] = m["node.key"]; delete(m, "node.key") },
		"oversize":       func(m map[string][]byte) { m["node.key"] = bytes.Repeat([]byte("a"), maxVPNServerFile+1) },
		"wrong identity": func(m map[string][]byte) {
			m["manifest.json"] = []byte(`{"version":1,"kind":"sgate-mesh-node","node_id":"server-e"}`)
		},
		"bad key": func(m map[string][]byte) { m["node.key"] = []byte("invalid key") },
		"wrong kind": func(m map[string][]byte) {
			m["manifest.json"] = []byte(`{"version":1,"kind":"sgate-mesh-ca","node_id":"server-d"}`)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			copy := map[string][]byte{}
			for k, v := range files {
				copy[k] = bytes.Clone(v)
			}
			change(copy)
			raw, e := writeCertificateArchive(copy)
			if e != nil {
				t.Fatal(e)
			}
			if _, _, _, e = readNodeCertificateArchive(raw, time.Now()); e == nil {
				t.Fatal("invalid archive accepted")
			}
		})
	}
	valid, _ := writeCertificateArchive(files)
	if _, _, _, err := readNodeCertificateArchive(valid, time.Now().AddDate(2, 0, 0)); err == nil {
		t.Fatal("expired leaf accepted")
	}
	if _, _, _, err := readNodeCertificateArchive(bytes.Repeat([]byte("a"), certificateArchiveLimit+1), time.Now()); err == nil {
		t.Fatal("large archive accepted")
	}
	var duplicate bytes.Buffer
	archive := zip.NewWriter(&duplicate)
	for _, name := range []string{"ca.pem", "ca.pem", "node.pem", "node.key"} {
		writer, _ := archive.Create(name)
		writer.Write(files[name])
	}
	archive.Close()
	if _, _, _, err := readNodeCertificateArchive(duplicate.Bytes(), time.Now()); err == nil {
		t.Fatal("duplicate entry accepted")
	}
}

func TestCertificateManagerRecognizesInstalledAuthorityWithoutReplacingIt(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	base := filepath.Dir(h.view.AppConfigPath)
	generated, err := createMeshIdentity(t.TempDir(), "authority-source", "new-ca", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "mesh-authority")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(generated.CAKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	os.WriteFile(filepath.Join(dir, "ca.pem"), []byte(generated.CAPEM), 0644)
	os.WriteFile(filepath.Join(dir, "ca.key"), key, 0600)
	list := request(h, "GET", "/api/vpn-certificates", nil, cookie, "", "")
	var response struct {
		Records []certificateRecord `json:"records"`
	}
	json.Unmarshal(list.Body.Bytes(), &response)
	if list.Code != 200 || len(response.Records) != 1 || response.Records[0].ID != "installed" || !response.Records[0].CanSign {
		t.Fatal("installed CA not listed", list.Code)
	}
	if bytes.Contains(list.Body.Bytes(), key) {
		t.Fatal("listing returned signing key")
	}
	node := decodeCertificateRecord(t, request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "issue-node", "id": "installed", "node_id": "server-f"}, cookie, csrf, ""))
	if node.IssuerID != "installed" {
		t.Fatal("wrong issuer")
	}
	decodeCertificateRecord(t, request(h, "POST", "/api/vpn-certificates", map[string]any{"action": "create-ca", "name": "Separate CA"}, cookie, csrf, ""))
	after, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if string(after) != generated.CAPEM {
		t.Fatal("creating a CA replaced the installed trust")
	}
	after, _ = os.ReadFile(filepath.Join(dir, "ca.key"))
	if !bytes.Equal(after, key) {
		t.Fatal("creating a CA replaced the installed signing key")
	}
}
