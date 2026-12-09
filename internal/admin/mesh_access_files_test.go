package admin

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestManagedMeshKeysAreRedactedRetainedAndRevoked(t *testing.T) {
	for _, field := range []string{"vpn-mesh-access-file", "vpn-mesh-members-file"} {
		t.Run(field, func(t *testing.T) {
			h, cfg := adminFixture(t)
			h.view.Role = "server"
			cookie, csrf := setupAccount(t, h, cfg)
			paths := map[string]string{field: ""}
			h.view.ServerVPNFilePaths = func() (map[string]string, error) { return paths, nil }
			key := strings.Repeat("a1", 32)
			row := map[string]any{"id": "node-b", "key": key}
			list := "members"
			if field == "vpn-mesh-access-file" {
				list = "access"
				row["ip"] = "192.0.2.20"
			} else {
				row["endpoints"] = []string{"tcp://192.0.2.20:8447"}
			}
			save := func(rows []map[string]any, revision string, create bool) *httptest.ResponseRecorder {
				return request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": field, list: rows, "revision": revision, "create": create}, cookie, csrf, "")
			}
			w := save([]map[string]any{row}, "", true)
			if w.Code != 200 || strings.Contains(w.Body.String(), key) {
				t.Fatal(w.Code, w.Body.String())
			}
			var f vpnServerFile
			json.Unmarshal(w.Body.Bytes(), &f)
			paths[field] = f.Path
			read := request(h, "GET", "/api/vpn-server-files?field="+field, nil, cookie, "", "")
			if read.Code != 200 || strings.Contains(read.Body.String(), key) || !strings.Contains(read.Body.String(), "node-b") {
				t.Fatal("key disclosure or missing row", read.Code, read.Body.String())
			}
			row["key"] = ""
			row["keep_key"] = true
			w = save([]map[string]any{row}, f.Revision, false)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			json.Unmarshal(w.Body.Bytes(), &f)
			data, _ := os.ReadFile(f.Path)
			if !strings.Contains(string(data), key) || strings.Contains(string(data), "keep_key") {
				t.Fatal("retained key lost or edit flags persisted")
			}
			row["id"] = "other-node"
			bad := save([]map[string]any{row}, f.Revision, false)
			if bad.Code != 400 {
				t.Fatal("key retained across identity change", bad.Code)
			}
			after, _ := os.ReadFile(f.Path)
			if string(after) != string(data) {
				t.Fatal("invalid edit changed grants")
			}
			row["id"] = "node-b"
			row["key"] = strings.Repeat("b2", 32)
			row["keep_key"] = false
			w = save([]map[string]any{row}, f.Revision, false)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			json.Unmarshal(w.Body.Bytes(), &f)
			data, _ = os.ReadFile(f.Path)
			if strings.Contains(string(data), key) {
				t.Fatal("rotation retained old key")
			}
			if field == "vpn-mesh-access-file" {
				w = save([]map[string]any{}, f.Revision, false)
				if w.Code != 200 {
					t.Fatal("cannot revoke all", w.Code, w.Body.String())
				}
			}
		})
	}
}
