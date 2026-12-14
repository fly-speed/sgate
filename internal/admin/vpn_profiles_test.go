package admin

import (
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

func TestClientVPNProfileSwitch(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	original := "vpn-server = tcp://a.example:8444/vpn\nvpn-key-file = a.key\nvpn-credentials-file = a.json\nvpn-require-account = true\nvpn-network = 10.77.0.0/16\n"
	if err := os.WriteFile(h.view.AppConfigPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "/api/vpn-profiles"
	key := strings.Repeat("be", 32)
	const password = "secret-test-profile"
	read := func() vpnProfile {
		data, e := os.ReadFile(h.view.AppConfigPath)
		if e != nil || !strings.Contains(string(data), "10.77.0.0/16") {
			t.Fatal("lost config")
		}
		p, e := currentProfile(data)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	list := func() (string, []any) {
		w := request(h, "GET", endpoint, nil, cookie, "", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), password) || strings.Contains(w.Body.String(), "a.key") {
			t.Fatal("profile list failed or leaked secrets", w.Code)
		}
		v := object(t, w)
		return v["revision"].(string), v["items"].([]any)
	}
	post := func(input map[string]string, status int) {
		w := request(h, "POST", endpoint, input, cookie, csrf, "")
		if w.Code != status {
			t.Fatalf("expected %d got %d %s", status, w.Code, w.Body.String())
		}
	}
	rev, items := list()
	if len(items) != 1 {
		t.Fatal("missing current")
	}
	add := map[string]string{"action": "add", "revision": rev, "name": "B", "server": "quic://b.example:8444/vpn", "key": key, "username": "alice", "password": password}
	if request(h, "POST", endpoint, add, cookie, "", "").Code != 403 {
		t.Fatal("CSRF accepted")
	}
	post(add, 200)
	post(add, 409)
	if read().KeyFile != "a.key" {
		t.Fatal("add changed active")
	}
	rev, items = list()
	id := func(i int) string { return items[i].(map[string]any)["id"].(string) }
	selectProfile := func(i, status int) {
		post(map[string]string{"action": "select", "id": id(i), "revision": rev}, status)
		rev, items = list()
	}
	h.view.RestartVPN = func() error { return errors.New("invalid settings") }
	selectProfile(1, 409)
	if read().KeyFile != "a.key" {
		t.Fatal("rollback failed")
	}
	var loaded *vpn.Prepared
	h.view.RestartVPN = func() error {
		fs := flag.NewFlagSet("client", flag.ContinueOnError)
		vpn.RegisterFlags(fs, "client")
		fs.Set("vpn-mode", "only")
		p := read()
		if p.KeyFile == "a.key" {
			return nil
		}
		for key, value := range p.edits() {
			if err := fs.Set(key, value); err != nil {
				return err
			}
		}
		var err error
		loaded, err = vpn.Prepare("client", fs)
		return err
	}
	h.view.Runtime = func() any { return map[string]any{"cli_overrides": []string{"vpn-key-file"}} }
	selectProfile(1, 409)
	h.view.Runtime = nil
	selectProfile(1, 200)
	if loaded == nil || loaded.Config.Username != "alice" || loaded.Config.Password != password || !loaded.Config.RequireAccount {
		t.Fatal("loader failed to enable authentication")
	}
	b := read()
	credentials, e := tunnel.LoadAccounts(b.Credentials)
	data, err := os.ReadFile(b.KeyFile)
	if b.Server != add["server"] || e != nil || len(credentials) != 1 || credentials[0].Username != "alice" || credentials[0].Password != password || err != nil || strings.TrimSpace(string(data)) != key {
		t.Fatal("mixed profiles")
	}
	add["revision"], add["name"], add["server"], add["key"] = rev, "C", "udp://c.example:8445/vpn", strings.Repeat("ad", 32)
	delete(add, "username")
	delete(add, "password")
	post(add, 200)
	rev, items = list()
	selectProfile(2, 200)
	if loaded.Config.Username != "" || loaded.Config.Password != "" || loaded.Config.RequireAccount {
		t.Fatal("loader retained credentials")
	}
	if p := read(); p.Credentials != "" || p.RequireAccount || p.KeyFile == b.KeyFile {
		t.Fatal("carried account to key-only profile")
	}
	selectProfile(0, 200)
	if p := read(); p.KeyFile != "a.key" || p.Credentials != "a.json" || !p.RequireAccount {
		t.Fatal("original not restored")
	}
	post(map[string]string{"action": "remove", "revision": rev, "id": id(0)}, 409)
	post(map[string]string{"action": "remove", "revision": rev, "id": id(1)}, 200)
	_, items = list()
	if len(items) != 2 {
		t.Fatal("remove failed")
	}
	h.view.Role = "server"
	if request(h, "GET", endpoint, nil, cookie, "", "").Code != 404 {
		t.Fatal("available on server")
	}
}
