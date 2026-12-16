package admin

import (
	"context"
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
		if e != nil {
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
	add := map[string]string{"action": "add", "network": "10.88.0.0/16", "revision": rev, "name": "B", "server": "quic://b.example:8444/vpn", "key": key, "username": "alice", "password": password}
	if request(h, "POST", endpoint, add, cookie, "", "").Code != 403 {
		t.Fatal("CSRF accepted")
	}
	h.view.TestVPNProfile = func(_ context.Context, fields map[string]string, auth *vpn.ProbeCredentials) (vpn.ProbeResult, error) {
		if fields["vpn-network"] != add["network"] || fields["vpn-server"] != add["server"] || len(auth.Key) != 32 || auth.Username != "alice" || auth.Password != password {
			t.Fatal("wrong probe draft")
		}
		return vpn.ProbeResult{OK: true}, nil
	}
	add["action"] = "test"
	add["network"] = "10.88.1.1/16"
	post(add, 400)
	add["network"] = "10.88.0.0/16"
	post(add, 200)
	if _, err := os.Stat(h.view.AppConfigPath + ".vpn-profiles.json"); !os.IsNotExist(err) {
		t.Fatal("test persisted profile")
	}
	add["action"] = "add"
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
	if b.Network != add["network"] || b.Server != add["server"] || e != nil || len(credentials) != 1 || credentials[0].Username != "alice" || credentials[0].Password != password || err != nil || strings.TrimSpace(string(data)) != key {
		t.Fatal("mixed profiles")
	}
	add["revision"], add["name"], add["server"], add["key"] = rev, "C", "udp://c.example:8445/vpn", strings.Repeat("ad", 32)
	add["network"] = "10.99.0.0/24"
	delete(add, "username")
	delete(add, "password")
	post(add, 200)
	rev, items = list()
	selectProfile(2, 200)
	if loaded.Config.Username != "" || loaded.Config.Password != "" || loaded.Config.RequireAccount {
		t.Fatal("loader retained credentials")
	}
	if p := read(); p.Network != "10.99.0.0/24" || p.Credentials != "" || p.RequireAccount || p.KeyFile == b.KeyFile {
		t.Fatal("carried account to key-only profile")
	}
	selectProfile(0, 200)
	if p := read(); p.Network != "10.77.0.0/16" || p.KeyFile != "a.key" || p.Credentials != "a.json" || !p.RequireAccount {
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

func TestLegacyProfilesKeepSharedNetworkWhenSwitching(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	const path = "/api/vpn-profiles"
	old := []byte(`[{"ID":"a","Server":"tcp://a.example:8444/vpn","KeyFile":"a.key"},{"ID":"b","Server":"tcp://b.example:8444/vpn","KeyFile":"b.key"}]`)
	index := h.view.AppConfigPath + ".vpn-profiles.json"
	if err := os.WriteFile(index, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.view.AppConfigPath, []byte("vpn-network = 10.44.0.0/16\nvpn-server = tcp://a.example:8444/vpn\nvpn-key-file = a.key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	get := func() map[string]any { return object(t, request(h, "GET", path, nil, cookie, "", "")) }
	data := get()
	for _, item := range data["items"].([]any) {
		if item.(map[string]any)["network"] != "10.44.0.0/16" {
			t.Fatal("lost inherited network")
		}
	}
	if raw, err := os.ReadFile(index); err != nil || string(raw) != string(old) {
		t.Fatal("GET modified profiles")
	}
	post := func(body map[string]any) {
		body["revision"] = data["revision"]
		w := request(h, "POST", path, body, cookie, csrf, "")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		data = get()
	}
	h.view.RestartVPN = func() error { return nil }
	post(map[string]any{"action": "add", "server": "udp://c.example:8445/vpn", "name": "C", "network": "10.55.0.0/24", "key": strings.Repeat("ab", 32)})
	post(map[string]any{"action": "select", "id": data["items"].([]any)[2].(map[string]any)["id"]})
	if data["network"] != "10.55.0.0/24" {
		t.Fatal("new profile did not apply")
	}
	post(map[string]any{"action": "select", "id": "b"})
	if data["network"] != "10.44.0.0/16" {
		t.Fatal("legacy subnet drifted")
	}
}

func TestVPNWizardSavedProfile(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	original := []byte("vpn-mode = only\nvpn-server = tcp://a.example:8444/vpn\nvpn-network = 10.77.0.0/16\nvpn-key-file = a.key\n")
	if err := os.WriteFile(h.view.AppConfigPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "/api/vpn-profiles"
	const password = "wizard-test-password"
	key := strings.Repeat("ab", 32)
	list := func() map[string]any {
		w := request(h, "GET", endpoint, nil, cookie, "", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), password) || strings.Contains(w.Body.String(), key) {
			t.Fatal("profile list failed or leaked credentials")
		}
		return object(t, w)
	}
	rev := list()["revision"]
	add := map[string]any{"ca": "b.pem", "skip_verify": false, "revision": rev, "action": "add", "name": "B", "server": "tcp://b.example:8444/vpn", "network": "10.88.0.0/16", "key": key, "username": "alice", "password": password}
	id := object(t, request(h, "POST", endpoint, add, cookie, csrf, ""))["id"]
	data := list()
	b := data["items"].([]any)[1].(map[string]any)
	if b["ca"] != "b.pem" || b["skip_verify"] != false || id == nil || b["id"] != id || b["username"] != "alice" || b["active"] != false {
		t.Fatal("new server not synced")
	}
	ref := map[string]any{"id": id, "revision": rev}
	body := map[string]any{"profile": ref, "fields": map[string]string{"vpn-tls-ca": "wrong.pem", "vpn-tls-skip-verify": "true", "vpn-server": "tcp://wrong.example:8444/vpn"}}
	tested := false
	h.view.TestVPN = func(_ context.Context, f map[string]string) (vpn.ProbeResult, error) {
		k, e := os.ReadFile(f["vpn-key-file"])
		a, err := tunnel.LoadAccounts(f["vpn-credentials-file"])
		if f["vpn-tls-ca"] != "b.pem" || f["vpn-tls-skip-verify"] != "false" || e != nil || strings.TrimSpace(string(k)) != key || err != nil || len(a) != 1 || a[0].Username != "alice" || a[0].Password != password || f["vpn-server"] != add["server"] || f["vpn-network"] != add["network"] {
			t.Fatal("wrong server credentials")
		}
		tested = true
		return vpn.ProbeResult{OK: true}, nil
	}
	if request(h, "POST", "/api/vpn-test", body, cookie, csrf, "").Code != 409 {
		t.Fatal("stale selection accepted")
	}
	ref["revision"] = data["revision"]
	if request(h, "POST", "/api/vpn-test", body, cookie, csrf, "").Code != 200 || !tested {
		t.Fatal("probe failed")
	}
	if raw, err := os.ReadFile(h.view.AppConfigPath); err != nil || string(raw) != string(original) {
		t.Fatal("test switched active config")
	}
	body["apply"] = true
	body["revision"] = h.configRevision(original)
	body["fields"] = map[string]string{}
	ref["revision"] = rev
	if request(h, "PUT", "/api/config", body, cookie, csrf, "").Code != 409 {
		t.Fatal("stale apply accepted")
	}
	ref["revision"] = data["revision"]
	w := request(h, "PUT", "/api/config", body, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatalf("apply failed %d %s", w.Code, w.Body.String())
	}
	items := list()["items"].([]any)
	if len(items) != 2 || items[1].(map[string]any)["active"] != true {
		t.Fatal("switch did not sync")
	}
}

func TestVPNProfileEditAndProbe(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	const endpoint = "/api/vpn-profiles"
	config := []byte("vpn-mode = only\nvpn-server = tcp://a.example:8444/vpn\nvpn-network = 10.77.0.0/16\nvpn-key-file = a.key\n")
	if err := os.WriteFile(h.view.AppConfigPath, config, 0600); err != nil {
		t.Fatal(err)
	}
	post := func(in vpnProfileInput, code int) {
		t.Helper()
		w := request(h, "POST", endpoint, in, cookie, csrf, "")
		if w.Code != code {
			t.Fatalf("unexpected %s response %d %s", in.Action, w.Code, w.Body.String())
		}
	}
	read := func() *vpnProfileStore {
		raw, e := os.ReadFile(h.view.AppConfigPath)
		if e != nil {
			t.Fatal(e)
		}
		s, e := h.readVPNProfiles(raw)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := read()
	h.view.RestartVPN = func() error { return errors.New("failed") }
	post(vpnProfileInput{Action: "edit", ID: s.list[0].ID, Revision: s.revision, Server: s.list[0].Server, Network: "10.77.0.0/24"}, 409)
	if read().revision != s.revision {
		t.Fatal("active edit was not rolled back")
	}
	post(vpnProfileInput{Action: "add", Revision: s.revision, Name: "B", Server: "tcp://b.example:8444/vpn", Network: "10.77.0.0/16", Username: "old", Password: "original", Key: strings.Repeat("ab", 32)}, 200)
	s = read()
	p := s.list[1]
	in := vpnProfileInput{Action: "test", ID: p.ID, Revision: s.revision}
	tested := false
	h.view.TestVPN = func(_ context.Context, f map[string]string) (vpn.ProbeResult, error) {
		if f["vpn-key-file"] != p.KeyFile || f["vpn-credentials-file"] != p.Credentials || f["vpn-server"] != p.Server {
			t.Fatal("wrong saved config")
		}
		tested = true
		return vpn.ProbeResult{OK: true}, nil
	}
	post(in, 200)
	if !tested || read().revision != s.revision {
		t.Fatal("saved probe")
	}
	in.Server = "tcp://new.example:8444/vpn"
	in.Network = "10.77.0.0/24"
	in.Username = "new"
	tested = false
	h.view.TestVPNProfile = func(_ context.Context, f map[string]string, a *vpn.ProbeCredentials) (vpn.ProbeResult, error) {
		if len(a.Key) != 32 || a.Key[0] != 0xab || a.Username != "new" || a.Password != "original" || f["vpn-network"] != in.Network {
			t.Fatal("wrong draft")
		}
		tested = true
		return vpn.ProbeResult{OK: true}, nil
	}
	post(in, 200)
	if !tested || read().revision != s.revision {
		t.Fatal("draft probe")
	}
	in.Action = "edit"
	in.Username = "old"
	post(in, 200)
	post(in, 409)
	s = read()
	if s.list[1].Credentials != p.Credentials || s.list[1].KeyFile != p.KeyFile || s.list[1].Network != in.Network || s.list[1].Server != in.Server || s.active != 0 {
		t.Fatal("inactive edit")
	}
	in.Revision = s.revision
	in.Username = "new"
	post(in, 200)
	s = read()
	if a, e := s.account(s.list[1]); e != nil || a.Password != "original" || a.Username != "new" {
		t.Fatal("password lost")
	}
	h.view.RestartVPN = func() error { return nil }
	post(vpnProfileInput{Action: "select", ID: p.ID, Revision: s.revision}, 200)
	in.Revision = read().revision
	in.Password = "replacement"
	in.Key = strings.Repeat("cd", 32)
	post(in, 200)
	s = read()
	if a, e := s.account(s.list[1]); e != nil || a.Password != "replacement" || s.active != 1 || s.list[1].KeyFile == p.KeyFile {
		t.Fatal("active edit")
	}
	if a, e := s.account(p); e != nil || a.Password != "original" {
		t.Fatal("overwrote original credentials")
	}
}

func TestProfileTrustWithP2P(t *testing.T) {
	skip := true
	p := vpnProfile{CA: "private.pem", Server: "quic://vpn.example:8444", SkipVerify: &skip}
	config := []byte("vpn-peer-mode = auto\n")
	if p.effectiveEdits(config, nil)["vpn-tls-skip-verify"] != "false" || p.effectiveEdits(config, map[string]string{"vpn-peer-mode": "relay"})["vpn-tls-skip-verify"] != "true" || !skip {
		t.Fatal("P2P trust leaked into relay mode")
	}
}

func TestPeerSkipVerifyProfileIsolation(t *testing.T) {
	h, _ := adminFixture(t)
	config := []byte("vpn-peer-mode = auto\nvpn-server = tcp://a.example:8444/vpn\nvpn-peer-skip-verify = true\n")
	store, err := h.readVPNProfiles(config)
	if err != nil {
		t.Fatal(err)
	}
	a := store.list[0]
	b := vpnProfile{ID: "b", Server: "quic://b.example:8444/vpn"}
	store.list = append(store.list, b)
	if err = store.save(); err != nil {
		t.Fatal(err)
	}
	store, err = h.readVPNProfiles(config)
	if err != nil {
		t.Fatal(err)
	}
	if !store.list[0].PeerSkipVerify || store.list[1].PeerSkipVerify {
		t.Fatal("profile exception leaked")
	}
	for _, tc := range []struct {
		p     vpnProfile
		value string
	}{{a, "false"}, {b, "true"}} {
		edits, _, err := h.resolveVPNProfile(config, &vpnProfileRef{ID: tc.p.ID, Revision: store.revision}, map[string]string{"vpn-peer-skip-verify": tc.value})
		if err != nil || edits["vpn-peer-skip-verify"] != tc.value {
			t.Fatalf("wizard override failed: %v", err)
		}
	}
}

func TestProfileProbeP2PVerification(t *testing.T) {
	h, cfg := adminFixture(t)
	cookie, csrf := setupAccount(t, h, cfg)
	const endpoint = "/api/vpn-profiles"
	config := []byte("vpn-peer-mode = auto\nvpn-server = tcp://a.example:8444/vpn\nvpn-network = 10.77.0.0/16\n")
	if err := os.WriteFile(h.view.AppConfigPath, config, 0600); err != nil {
		t.Fatal(err)
	}
	list := func() map[string]any { return object(t, request(h, "GET", endpoint, nil, cookie, "", "")) }
	data := list()
	if data["p2p_enabled"] != true {
		t.Fatal("expected P2P mode")
	}
	input := map[string]any{"action": "test", "name": "B", "revision": data["revision"], "server": "quic://b.example:8444/vpn", "network": "10.77.0.0/16", "skip_verify": true, "key": strings.Repeat("ab", 32)}
	post := func() {
		t.Helper()
		if w := request(h, "POST", endpoint, input, cookie, csrf, ""); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, skip := range []bool{false, true} {
		input["peer_skip_verify"] = skip
		called := false
		h.view.TestVPNProfile = func(_ context.Context, f map[string]string, _ *vpn.ProbeCredentials) (vpn.ProbeResult, error) {
			called = true
			if (f["vpn-peer-skip-verify"] == "true") != skip || (f["vpn-tls-skip-verify"] == "true") != skip {
				t.Fatal("wrong P2P policy")
			}
			return vpn.ProbeResult{OK: true}, nil
		}
		post()
		if !called || list()["revision"] != data["revision"] {
			t.Fatal("probe did not use an isolated draft")
		}
	}
	input["action"] = "add"
	post()
	data = list()
	items := data["items"].([]any)
	p := items[1].(map[string]any)
	if p["peer_skip_verify"] != true || items[0].(map[string]any)["peer_skip_verify"] != false {
		t.Fatal("exception not isolated")
	}
	input["action"] = "edit"
	input["id"] = p["id"]
	input["revision"] = data["revision"]
	input["key"] = ""
	input["peer_skip_verify"] = false
	input["ca"] = "trusted.pem"
	post()
	if list()["items"].([]any)[1].(map[string]any)["peer_skip_verify"] != false {
		t.Fatal("exception not cleared")
	}
}
