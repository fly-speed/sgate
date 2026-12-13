package admin

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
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
			row := map[string]any{"id": "node-b", "key": key, "relay": true}
			list := "members"
			if field == "vpn-mesh-access-file" {
				list = "access"
				row["ip"] = "192.0.2.20"
			} else {
				row["endpoints"] = []string{"tcp://192.0.2.20:8447"}
			}
			draftPath := ""
			save := func(rows []map[string]any, revision string, create bool) *httptest.ResponseRecorder {
				return request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": field, list: rows, "revision": revision, "create": create, "path": draftPath}, cookie, csrf, "")
			}
			if list == "members" {
				for _, obsolete := range []string{"connect", "endpoint", "ip", "pool"} {
					row[obsolete] = ""
					if response := save([]map[string]any{row}, "", true); response.Code != 400 {
						t.Fatalf("obsolete member field %s returned %d", obsolete, response.Code)
					}
					delete(row, obsolete)
				}
			}
			w := save([]map[string]any{row}, "", true)
			if w.Code != 200 || strings.Contains(w.Body.String(), key) {
				t.Fatal(w.Code, w.Body.String())
			}
			var f vpnServerFile
			json.Unmarshal(w.Body.Bytes(), &f)
			draftPath = f.Path
			// Reopen and keep editing before saving the path into configuration.
			if paths[field] != "" {
				t.Fatal("creation changed configured path")
			}
			for _, badPath := range []string{f.Path + ".other", h.view.AppConfigPath} {
				bad := request(h, "GET", "/api/vpn-server-files?field="+field+"&path="+url.QueryEscape(badPath), nil, cookie, "", "")
				if bad.Code != 409 {
					t.Fatal("unissued path accepted", bad.Code)
				}
				bad = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": field, "path": badPath, "revision": f.Revision, list: []map[string]any{row}}, cookie, csrf, "")
				if bad.Code != 409 {
					t.Fatal("unissued update accepted", bad.Code)
				}
			}
			otherField := "vpn-mesh-members-file"
			if field == otherField {
				otherField = "vpn-mesh-access-file"
			}
			paths[otherField] = ""
			bad := request(h, "GET", "/api/vpn-server-files?field="+otherField+"&path="+url.QueryEscape(f.Path), nil, cookie, "", "")
			if bad.Code != 409 {
				t.Fatal("cross-field path accepted", bad.Code)
			}
			read := request(h, "GET", "/api/vpn-server-files?field="+field+"&path="+url.QueryEscape(draftPath), nil, cookie, "", "")
			if read.Code != 200 || !strings.Contains(read.Body.String(), `"relay":true`) || strings.Contains(read.Body.String(), key) || !strings.Contains(read.Body.String(), "node-b") {
				t.Fatal("key disclosure or missing row", read.Code, read.Body.String())
			}
			row["key"] = ""
			row["keep_key"] = true
			if field == "vpn-mesh-access-file" {
				row["ip"] = "192.0.2.21"
			} else {
				row["endpoints"] = []string{"tcp://192.0.2.21:8447"}
			}
			w = save([]map[string]any{row}, f.Revision, false)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			stale := save([]map[string]any{row}, f.Revision, false)
			if stale.Code != 409 {
				t.Fatal("stale draft edit accepted", stale.Code)
			}
			json.Unmarshal(w.Body.Bytes(), &f)
			data, _ := os.ReadFile(f.Path)
			if !strings.Contains(string(data), key) || strings.Contains(string(data), "keep_key") {
				t.Fatal("retained key lost or edit flags persisted")
			}
			row["id"] = "other-node"
			bad = save([]map[string]any{row}, f.Revision, false)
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
			{
				w = save([]map[string]any{}, f.Revision, false)
				if w.Code != 200 {
					t.Fatal("cannot revoke all", w.Code, w.Body.String())
				}
				json.Unmarshal(w.Body.Bytes(), &f)
				data, _ = os.ReadFile(f.Path)
				if string(data) != "[]" {
					t.Fatal("empty list not saved as JSON array")
				}
				reopened := request(h, "GET", "/api/vpn-server-files?field="+field+"&path="+url.QueryEscape(f.Path), nil, cookie, "", "")
				if reopened.Code != 200 {
					t.Fatal("cannot reopen empty file", reopened.Body.String())
				}
				var empty vpnServerFile
				json.Unmarshal(reopened.Body.Bytes(), &empty)
				if len(empty.Members) != 0 || len(empty.Access) != 0 {
					t.Fatal("reopened empty list gained entries")
				}
				w = save([]map[string]any{row}, empty.Revision, false)
				if w.Code != 200 {
					t.Fatal("cannot add after clearing", w.Body.String())
				}
			}
		})
	}
}

func TestManagedMeshRevealOnlyRequestedKey(t *testing.T) {
	for _, field := range []string{"vpn-mesh-access-file", "vpn-mesh-members-file"} {
		t.Run(field, func(t *testing.T) {
			h, cfg := adminFixture(t)
			h.view.Role = "server"
			cookie, csrf := setupAccount(t, h, cfg)
			h.view.ServerVPNFilePaths = func() (map[string]string, error) { return map[string]string{field: ""}, nil }
			key, other := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
			list := "members"
			rows := []map[string]any{{"id": "node-b", "key": key, "endpoints": []string{"tcp://192.0.2.20:8447"}}, {"id": "node-c", "key": other, "endpoints": []string{"tcp://192.0.2.21:8447"}}}
			if field == "vpn-mesh-access-file" {
				list = "access"
				rows = []map[string]any{{"id": "node-b", "ip": "192.0.2.20", "key": key}, {"id": "node-c", "ip": "192.0.2.21", "key": other}}
			}
			w := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": field, "create": true, list: rows}, cookie, csrf, "")
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			var file vpnServerFile
			if err := json.Unmarshal(w.Body.Bytes(), &file); err != nil {
				t.Fatal(err)
			}
			endpoint := "/api/vpn-server-files?field=" + field + "&path=" + url.QueryEscape(file.Path)
			reveal := endpoint + "&reveal_key=node-b&revision=" + file.Revision
			w = request(h, "GET", reveal, nil, cookie, "", "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), other) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("incorrect key reveal", w.Code)
			}
			w = request(h, "GET", endpoint, nil, cookie, "", "")
			if w.Code != 200 || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), other) {
				t.Fatal("default read disclosed key", w.Code)
			}
			w = request(h, "GET", reveal, nil, nil, "", "")
			if w.Code != 401 {
				t.Fatal("unauthenticated reveal accepted", w.Code)
			}
			w = request(h, "GET", endpoint+"&reveal_key=node-b&revision=stale", nil, cookie, "", "")
			if w.Code != 409 || strings.Contains(w.Body.String(), key) {
				t.Fatal("stale reveal accepted", w.Code)
			}
		})
	}
}
