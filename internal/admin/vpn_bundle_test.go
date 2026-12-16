package admin

import (
	"crypto/tls"
	"encoding/pem"
	"flag"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

func TestVPNBundleRoundTrip(t *testing.T) {
	t.Run("strict", func(t *testing.T) { testVPNBundleRoundTrip(t, false) })
	t.Run("p2p-testing", func(t *testing.T) { testVPNBundleRoundTrip(t, true) })
}
func testVPNBundleRoundTrip(t *testing.T, skip bool) {
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	const path = "/api/vpn-bundle"
	serverFile := h.view.AppConfigPath
	file := filepath.Join(filepath.Dir(serverFile), "accounts-vpn.json")
	accounts := []tunnel.Account{{Username: "alice", Password: "private-alice"}, {Username: "bob", Password: "private-bob", Disabled: true}}
	data, err := tunnel.EncodeAccounts(accounts)
	if err != nil || os.WriteFile(file, data, 0600) != nil || os.WriteFile(serverFile, []byte("vpn-accounts-file = accounts-vpn.json\n"), 0600) != nil {
		t.Fatal("fixture", err)
	}
	c := vpn.Config{Address: "127.0.0.1:0", MTU: 1280, RequireAccount: true, Network: netip.MustParsePrefix("10.88.0.0/16"), Key: []byte(strings.Repeat("x", 32)), TLS: &tls.Config{Certificates: seed.TLS.Certificates}}
	if err := c.LoadAccountFile(file, true); err != nil {
		t.Fatal(err)
	}
	dev, other := net.Pipe()
	defer other.Close()
	server, err := vpn.ListenServer(c, dev)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.Serve(t.Context())
	address := "quic://" + server.Addr().String() + "/vpn"
	h.view.VPNExportConfig = func() *vpn.Config { return &c }
	h.view.ManageVPNAccounts = func(change *VPNAccountChange) (VPNAccountsSnapshot, error) {
		return ManageVPNAccountFile(serverFile, "server", "", nil, change)
	}
	v, err := h.view.ManageVPNAccounts(nil)
	if err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"action": "export", "revision": v.Revision, "username": "alice", "server": address}
	post := func(status int) map[string]any {
		t.Helper()
		w := request(h, "POST", path, input, cookie, csrf, "")
		if w.Code != status {
			t.Fatalf("want %d got %d", status, w.Code)
		}
		if strings.Contains(w.Body.String(), "private-") || strings.Contains(w.Body.String(), "7878787878787878") {
			t.Fatal("secrets exposed")
		}
		return object(t, w)
	}
	if request(h, "POST", path, input, cookie, "", "").Code != 403 {
		t.Fatal("missing csrf accepted")
	}
	input["username"] = "bob"
	post(400)
	input["username"] = "alice"
	input["server"] = "quic://192.0.2.1:8444/vpn"
	post(400)
	input["server"] = address
	current := c
	c.VerifyAccount = nil
	post(409)
	c = current
	input["name"] = "office"
	options := map[string]string{"vpn-peer-mode": "auto", "vpn-ice-policy": "all", "vpn-mtu": "1280", "vpn-dns": "10.88.0.1", "vpn-ip-whitelist": "192.168.0.0/16"}
	input["options"] = options
	post(400) // Discovery is not available.
	c.PeerListen = "0.0.0.0:8446"
	c.AllowClientToClient = true
	options["vpn-tls-skip-verify"] = "true"
	post(400)
	delete(options, "vpn-tls-skip-verify")
	options["vpn-ip-whitelist"] = "10.88.0.0/24"
	post(400)
	options["vpn-ip-whitelist"] = "192.168.0.0/16"
	if file := post(200)["file"].(string); !strings.HasPrefix(file, bundleVersion) {
		t.Fatal("unexpected automatic profile version")
	}
	options["vpn-ice-servers-file"] = "/tmp/not-portable"
	post(400)
	delete(options, "vpn-ice-servers-file")
	input["ice"] = `[{"urls":["turns:relay.example.com:8450?transport=tcp"],"ca_file":"remote.pem","username":"bob","credential":"private-turn"}]`
	post(400)
	options["vpn-ice-policy"] = "relay"
	input["ice"] = `[{"urls":["stun:stun.example.com:3478"]}]`
	post(400)
	options["vpn-ice-policy"] = "all"
	const ice = `[{"urls":["turn:relay.example.com:8449?transport=udp"],"username":"bob","credential":"private-turn"}]`
	input["ice"] = ice
	version := bundleICEVersion
	if skip {
		version = bundlePeerTestVersion
		input["peer_skip_verify"] = true
		options["vpn-peer-mode"] = "relay"
		post(400)
		options["vpn-peer-mode"] = "auto"
		input["server"] = "quic://192.0.2.1:8444/vpn"
		post(200)
		input["server"] = address
	}
	bundle := post(200)
	if !strings.HasPrefix(bundle["file"].(string), version) {
		t.Fatal("missing ICE version")
	}
	b, ok := openBundle(bundle["file"].(string), bundle["code"].(string))
	if !ok || b.Username != "alice" || b.Password != "private-alice" || b.Network != "10.88.0.0/16" || b.Key != strings.Repeat("78", 32) {
		t.Fatal("bad payload")
	}
	h.view.Role = "client"
	post(404)
	h.view.AppConfigPath = filepath.Join(t.TempDir(), "client.cf")
	original := []byte("vpn-network = 10.77.0.0/16\nvpn-tls-skip-verify = true\n")
	if err := os.WriteFile(h.view.AppConfigPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := h.readVPNProfiles(original)
	if err != nil {
		t.Fatal(err)
	}
	input = map[string]any{"action": "preview", "file": bundle["file"].(string), "revision": s.revision, "code": "bad"}
	post(400)
	input["code"] = bundle["code"].(string)
	input["file"] = input["file"].(string) + "A"
	post(400)
	input["file"] = bundle["file"].(string)
	if preview := post(200); preview["peer_skip_verify"] != skip || preview["custom_ice"] != true || preview["username"] != "alice" || preview["name"] != "office" {
		t.Fatal("wrong preview")
	}
	if files, _ := os.ReadDir(filepath.Dir(h.view.AppConfigPath)); len(files) != 1 {
		t.Fatal("preview wrote files")
	}
	input["action"] = "import"
	if skip {
		post(400)
		input["confirm_peer_skip"] = true
	}
	// Direct import uses the server-provided name without a client override.
	post(200)
	post(409)
	s, err = h.readVPNProfiles(original)
	if err != nil || len(s.list) != 1 {
		t.Fatal("list", err)
	}
	p := s.list[0]
	if data, e := os.ReadFile(p.edits()["vpn-ice-servers-file"]); e != nil || string(data) != ice {
		t.Fatal("missing local ICE file", e)
	}
	if p.Name != "office" {
		t.Fatal("lost name")
	}
	for k, v := range options {
		if p.effectiveEdits(original, nil)[k] != v {
			t.Fatal("missing", k)
		}
	}
	if _, ok := p.effectiveEdits(original, map[string]string{"vpn-peer-mode": "relay"})["vpn-peer-mode"]; ok {
		t.Fatal("overrode wizard choice")
	}
	pin, _ := os.ReadFile(p.CA)
	block, _ := pem.Decode(pin)
	account, err := s.account(p)
	if block == nil || string(block.Bytes) != string(seed.Certificate().Raw) || !strings.HasPrefix(string(pin), "# sgate VPN pinned leaf") || *p.SkipVerify || p.PeerSkipVerify != skip || !p.RequireAccount {
		t.Fatal("not pinned")
	}
	if err != nil || account.Username != "alice" || account.Password != "private-alice" {
		t.Fatal("account mismatch")
	}
	if raw, _ := os.ReadFile(h.view.AppConfigPath); string(raw) != string(original) {
		t.Fatal("changed active config")
	}
	fs := flag.NewFlagSet("bundle-client", flag.ContinueOnError)
	vpn.RegisterFlags(fs, "client")
	edits := p.edits()
	edits["vpn-mode"] = "only"

	for k, v := range edits {
		if err := fs.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	prepared, err := vpn.Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := prepared.Resolve(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result := vpn.Probe(t.Context(), client); !result.OK {
		t.Fatal(result)
	}
	input["revision"] = s.revision
	post(400)
	h.view.RestartVPN = func() error { return nil }
	w := request(h, "POST", "/api/vpn-profiles", map[string]string{"action": "select", "id": p.ID, "revision": s.revision}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal("first switch", w.Code, w.Body.String())
	}
	saved, err := os.ReadFile(h.view.AppConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := configFields(string(saved))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, field := range fields {
		got[field.Key] = field.Value
	}
	for k, v := range options {
		if got[k] != v {
			t.Fatal("switch lost", k)
		}
	}
	if got["vpn-ice-servers-file"] != p.edits()["vpn-ice-servers-file"] {
		t.Fatal("switch lost ICE path")
	}
	if (got["vpn-peer-skip-verify"] == "true") != skip {
		t.Fatal("wrong P2P verification setting")
	}
	if got["vpn-mode"] != "both" || got["vpn-tls-skip-verify"] != "false" {
		t.Fatal("first switch mode or verification")
	}
}

func TestBundleRestoreProfileSettings(t *testing.T) {
	h, _ := adminFixture(t)
	original := []byte("vpn-server = quic://office.test:8444/vpn\nvpn-key-file = office.key\nvpn-dns = 1.1.1.1\nvpn-ice-servers-file = office.json\nvpn-peer-mode = relay\n")
	store, err := h.readVPNProfiles(original)
	if err != nil {
		t.Fatal(err)
	}
	store.list = append(store.list, vpnProfile{ID: "new", Name: "new", Server: "quic://new.test:8444/vpn", KeyFile: "new.key", Options: map[string]string{"vpn-peer-mode": "auto", "vpn-dns": "10.77.1.1", "vpn-ice-servers-file": "new.json"}})
	if err = store.save(); err != nil {
		t.Fatal(err)
	}
	store, err = h.readVPNProfiles(original)
	if err != nil || store.active != 0 {
		t.Fatal("active", err)
	}
	if err = store.save(); err != nil {
		t.Fatal(err)
	}
	next := []byte("vpn-server = quic://new.test:8444/vpn\nvpn-key-file = new.key\nvpn-dns = 10.77.1.1\nvpn-ice-servers-file = new.json\nvpn-peer-mode = auto\n")
	store, err = h.readVPNProfiles(next)
	if err != nil || store.active != 1 {
		t.Fatal("switched", err)
	}
	edits := store.list[0].effectiveEdits(next, nil)
	if edits["vpn-ice-servers-file"] != "office.json" {
		t.Fatal("failed to restore office ICE settings")
	}
	store.list = append(store.list, vpnProfile{ID: "third", Name: "third", Server: "quic://third.test:8444/vpn", KeyFile: "third.key"})
	if err = store.save(); err != nil {
		t.Fatal(err)
	}
	store, err = h.readVPNProfiles(next)
	if err != nil {
		t.Fatal(err)
	}
	if path, ok := store.list[2].edits()["vpn-ice-servers-file"]; !ok || path != "" {
		t.Fatal("inherited another profile's TURN file")
	}
	if edits["vpn-dns"] != "1.1.1.1" || edits["vpn-peer-mode"] != "relay" {
		t.Fatal("original settings lost")
	}
}
