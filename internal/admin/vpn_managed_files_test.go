package admin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedTURNFileCreationAndPasswordPreservation(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	paths := map[string]string{"vpn-turn-accounts-file": ""}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return paths, nil }
	read := request(h, "GET", "/api/vpn-server-files?field=vpn-turn-accounts-file", nil, cookie, "", "")
	if read.Code != 200 {
		t.Fatal(read.Code, read.Body.String())
	}
	password := "temporary-test-password"
	w := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-turn-accounts-file", "create": true, "users": []map[string]any{{"username": "alice", "password": password}}}, cookie, csrf, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), password) {
		t.Fatal(w.Code, w.Body.String())
	}
	var saved vpnServerFile
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	paths["vpn-turn-accounts-file"] = saved.Path
	info, err := os.Stat(saved.Path)
	if err != nil || info.Mode().Perm() != 0600 || filepath.Ext(saved.Path) != ".json" {
		t.Fatal("file not private JSON", err)
	}
	read = request(h, "GET", "/api/vpn-server-files?field=vpn-turn-accounts-file", nil, cookie, "", "")
	if read.Code != 200 || strings.Contains(read.Body.String(), password) || !strings.Contains(read.Body.String(), `"has_password":true`) {
		t.Fatal(read.Code, read.Body.String())
	}
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-turn-accounts-file", "revision": saved.Revision, "users": []map[string]any{{"username": "alice", "keep_password": true}, {"username": "bob", "password": "another-test-password"}}}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	data, err := os.ReadFile(saved.Path)
	if err != nil || !strings.Contains(string(data), password) || !strings.Contains(string(data), "bob") {
		t.Fatal("existing password lost", err)
	}
	old := saved.Revision
	json.Unmarshal(w.Body.Bytes(), &saved)
	stale := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-turn-accounts-file", "revision": old, "content": `{"users":{"eve":"not-a-real-secret"}}`}, cookie, csrf, "")
	if stale.Code != 409 {
		t.Fatal("stale revision accepted", stale.Code)
	}
	duplicate := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-turn-accounts-file", "revision": saved.Revision, "content": `{"users":{"alice":"one-test-password","alice":"two-test-password"}}`}, cookie, csrf, "")
	if duplicate.Code != 400 {
		t.Fatal("duplicate uploaded usernames accepted", duplicate.Code)
	}
	for _, rows := range [][]map[string]any{
		{{"username": "alice", "password": "short"}},
		{{"username": "alice", "password": password}, {"username": "alice", "password": password}},
		{{"username": "unknown", "keep_password": true}},
	} {
		bad := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-turn-accounts-file", "revision": saved.Revision, "users": rows}, cookie, csrf, "")
		if bad.Code != 400 {
			t.Fatal("invalid users accepted", bad.Code)
		}
		after, _ := os.ReadFile(saved.Path)
		if string(after) != string(data) {
			t.Fatal("invalid save changed file")
		}
	}
	if w := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-turn-accounts-file", "revision": saved.Revision, "content": "{}"}, cookie, "", ""); w.Code != 403 {
		t.Fatal("CSRF bypass", w.Code)
	}
}

func TestManagedMeshFileValidatesMembersAndCertificateUploads(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	paths := map[string]string{"vpn-mesh-members-file": "", "vpn-mesh-ca": "", "vpn-mesh-cert": "", "vpn-mesh-key": ""}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return paths, nil }
	member := `[{"id":"server-a","key":"abababababababababababababababababababababababababababababababab","endpoints":["quic://192.0.2.10:8447","tcp://192.0.2.10:8447"],"relay":true}]`
	w := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-members-file", "create": true, "content": member}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var file vpnServerFile
	json.Unmarshal(w.Body.Bytes(), &file)
	paths["vpn-mesh-members-file"] = file.Path
	read := request(h, "GET", "/api/vpn-server-files?field=vpn-mesh-members-file", nil, cookie, "", "")
	if read.Code != 200 || !strings.Contains(read.Body.String(), "server-a") {
		t.Fatal(read.Code, read.Body.String())
	}
	for _, bad := range []string{"null", strings.Replace(member, "endpoints", "endpoint", 1), strings.Replace(member, "192.0.2.10:8447", "invalid", 1), member + " []"} {
		w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-members-file", "revision": file.Revision, "content": bad}, cookie, csrf, "")
		if w.Code != 400 {
			t.Fatal("invalid member file accepted", w.Code, w.Body.String())
		}
	}
	for field, name := range map[string]string{"vpn-mesh-ca": "mesh-ca.pem", "vpn-mesh-cert": "server-a.pem", "vpn-mesh-key": "server-a.key"} {
		raw, err := os.ReadFile(filepath.Join("../../samples/mesh-default", name))
		if err != nil {
			t.Fatal(err)
		}
		w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": field, "create": true, "content": string(raw)}, cookie, csrf, "")
		if w.Code != 200 {
			t.Fatal(field, w.Code, w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &file)
		stored, err := os.ReadFile(file.Path)
		if err != nil || string(stored) != string(raw) {
			t.Fatal("certificate upload changed content", err)
		}
	}
}
