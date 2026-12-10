package admin

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"strings"
	"testing"

	"sgate/internal/vpn"
)

func TestVPNFileSaveAuditIdentifiesRelayChangeWithoutSecrets(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	paths := map[string]string{"vpn-mesh-members-file": ""}
	h.view.ServerVPNFilePaths = func() (map[string]string, error) { return paths, nil }
	capture, err := os.CreateTemp(t.TempDir(), "audit-*")
	if err != nil {
		t.Fatal(err)
	}
	original := log.Writer()
	log.SetOutput(capture)
	defer func() { log.SetOutput(original); capture.Close() }()
	key := strings.Repeat("ab", 32)
	w := request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-members-file", "create": true, "members": []map[string]any{{"id": "node-b", "endpoints": []string{"tcp://192.0.2.20:8447"}, "key": key, "relay": false}}}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var saved vpnServerFile
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	paths["vpn-mesh-members-file"] = saved.Path
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-members-file", "revision": saved.Revision, "members": []map[string]any{{"id": "node-b", "connect": "passive", "endpoints": []string{}, "keep_key": true, "relay": true}}}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	fileBytes, err := os.ReadFile(saved.Path)
	if err != nil {
		t.Fatal(err)
	}
	members, err := vpn.DecodeMeshMembers(fileBytes)
	if err != nil || len(members) != 1 || members[0].Connect != "passive" || members[0].Key != key || len(members[0].Endpoints) != 0 {
		t.Fatal("passive mode/key not preserved")
	}
	before, _ := os.ReadFile(capture.Name())
	request(h, "GET", "/api/vpn-server-files?field=vpn-mesh-members-file", nil, cookie, "", "")
	w = request(h, "PUT", "/api/vpn-server-files", map[string]any{"field": "vpn-mesh-members-file", "revision": saved.Revision, "content": "invalid"}, cookie, csrf, "")
	if w.Code != 409 {
		t.Fatal(w.Code)
	}
	data, _ := os.ReadFile(capture.Name())
	if !bytes.Equal(before, data) {
		t.Fatal("read or rejected write emitted a successful-write audit")
	}
	for _, secret := range []string{key, cookie.Value, csrf, "test-management-password"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("audit disclosed a credential")
		}
	}
	var records []map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		if _, raw, ok := strings.Cut(line, "admin_audit "); ok {
			var record map[string]any
			if err := json.Unmarshal([]byte(raw), &record); err != nil {
				t.Fatal(err)
			}
			records = append(records, record)
		}
	}
	if len(records) != 2 {
		t.Fatal("unexpected number of save records", len(records))
	}
	last := records[1]
	if last["actor"] != "admin" || last["peer"] != "192.0.2.1:1234" || last["field"] != "vpn-mesh-members-file" || last["created"] != false || last["previous_revision"] == last["revision"] {
		t.Fatal("missing save attribution")
	}
	directions := last["connection_changes"].([]any)
	if len(directions) != 1 || directions[0].(map[string]any)["before"] != "auto" || directions[0].(map[string]any)["after"] != "passive" {
		t.Fatal("missing connection-mode audit")
	}
	changes := last["relay_changes"].([]any)
	if len(changes) != 1 {
		t.Fatal("missing relay delta")
	}
	delta := changes[0].(map[string]any)
	if delta["id"] != "node-b" || delta["before"] != false || delta["after"] != true {
		t.Fatal("incorrect relay delta")
	}
}
