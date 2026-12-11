package admin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMeshAccessFileSavePublishesLiveOnlyAfterSuccessfulCommit(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	path := filepath.Join(filepath.Dir(h.view.AppConfigPath), "access.json")
	os.WriteFile(path, []byte("[]"), 0600)
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return map[string]string{"vpn-mesh-access-file": path}, nil }
	calls := 0
	h.view.SaveMeshAccess = func(target string, data []byte, save func() error) (bool, error) {
		calls++
		if target != path {
			t.Fatal("wrong active path")
		}
		old, _ := os.ReadFile(path)
		if string(old) != "[]" {
			t.Fatal("file changed before validation")
		}
		return true, save()
	}
	w := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-access-file", "revision": vpnServerFileRevision(path), "content": "[ ]"}, cookie, csrf, "")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"live_applied":true`)) || calls != 1 || h.credentialFilesPending {
		t.Fatal("live save result", w.Code, w.Body.String())
	}
	before, _ := os.ReadFile(path)
	h.view.SaveMeshAccess = func(string, []byte, func() error) (bool, error) { return false, errors.New("invalid active grant") }
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-access-file", "revision": vpnServerFileRevision(path), "content": "[]"}, cookie, csrf, "")
	after, _ := os.ReadFile(path)
	if w.Code != 400 || !bytes.Equal(before, after) || h.credentialFilesPending {
		t.Fatal("failed reload changed file or pending state", w.Code)
	}
	calls = 0
	h.view.SaveMeshAccess = func(string, []byte, func() error) (bool, error) { calls++; return true, nil }
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-access-file", "create": true, "revision": "", "content": "[]"}, cookie, csrf, "")
	// Existing configured files cannot be silently replaced by a create request.
	if w.Code != 409 || calls != 0 {
		t.Fatal("create bypassed configured file revision", w.Code)
	}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return map[string]string{"vpn-mesh-access-file": ""}, nil }
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-access-file", "create": true, "revision": "", "content": "[]"}, cookie, csrf, "")
	if w.Code != 200 || calls != 0 || bytes.Contains(w.Body.Bytes(), []byte(`"live_applied":true`)) {
		t.Fatal("draft creation altered admission", w.Code)
	}
}
