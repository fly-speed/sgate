package app

import (
	"errors"
	"os"
	"path/filepath"
	"sgate/internal/vpn"
	"slices"
	"strings"
	"testing"
)

func TestServerVPNFilePathsResolveDormantSettingsAndOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.conf")
	content := "vpn-mode = disabled\nvpn-tls-cert = vpn-cert.pem\ntls-key = proxy-key.pem\nkey-file = shared.key\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	c := &controller{
		role: "server", path: path, original: appFlags("server"),
		args: []string{"-config", path, "-vpn-tls-key=override-key.pem"}, overrides: []string{"vpn-tls-key"},
	}
	paths, err := c.serverVPNFilePaths()
	if err != nil {
		t.Fatal(err)
	}
	for field, name := range map[string]string{
		"vpn-tls-cert": "vpn-cert.pem", "vpn-tls-key": "override-key.pem", "vpn-key-file": "shared.key",
	} {
		want, err := filepath.Abs(name)
		if err != nil || paths[field] != want {
			t.Fatalf("%s: got %q, want %q (%v)", field, paths[field], want, err)
		}
	}
}

func TestServerVPNKeyPathTreatsQuotedEmptyValuesAsUnset(t *testing.T) {
	for _, tc := range []struct {
		name, keyFile, vpnKeyFile, override, want string
	}{
		{"quoted empty", "shared.key", "''", "", "shared.key"},
		{"saved literal quotes", "shared.key", "\"''\"", "", "shared.key"},
		{"launcher literal quotes", "shared.key", "vpn.key", "-vpn-key-file=''", "shared.key"},
		{"no file", "\"''\"", "\"''\"", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.cf")
			content := "service server {\n vpn-mode = disabled\n key-file = " + tc.keyFile +
				"\n vpn-key-file = " + tc.vpnKeyFile + "\n}\n"
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			c := &controller{role: "server", path: path, original: appFlags("server"), args: []string{"-config", path}}
			if tc.override != "" {
				c.args = append(c.args, tc.override)
				c.overrides = []string{"vpn-key-file"}
			}
			paths, err := c.serverVPNFilePaths()
			if err != nil {
				t.Fatal(err)
			}
			want := tc.want
			if want != "" {
				want, err = filepath.Abs(want)
				if err != nil {
					t.Fatal(err)
				}
			}
			if got, ok := paths["vpn-key-file"]; !ok || got != want {
				t.Fatalf("VPN key path = %q, present = %t, want %q", got, ok, want)
			}
		})
	}
}

func TestServerVPNFilePathsIncludeUnconfiguredCertificateFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.conf")
	if err := os.WriteFile(path, []byte("vpn-mode = disabled\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := &controller{role: "server", path: path, original: appFlags("server"), args: []string{"-config", path}}
	paths, err := c.serverVPNFilePaths()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"vpn-tls-cert", "vpn-tls-key"} {
		if path, ok := paths[field]; !ok || path != "" {
			t.Fatalf("%s: path=%q, present=%t", field, path, ok)
		}
	}
}

func TestServerVPNWizardPreflightUsesDraftsAndCLIOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.cf")
	key := filepath.Join(dir, "shared.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	content := "vpn-mode = disabled\nkey-file = " + key + "\nvpn-require-account = true\nvpn-tls-cert = saved.pem\nvpn-tls-key = saved.key\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	c := &controller{role: "server", path: path, original: appFlags("server"), args: []string{"-config", path}}
	fields := map[string]string{"vpn-tls-cert": filepath.Join(dir, "draft.pem"), "vpn-tls-key": filepath.Join(dir, "draft.key")}
	if err := c.validateServerVPN(fields, true); err == nil || !strings.Contains(err.Error(), "draft.pem") {
		t.Fatalf("draft certificate not checked: %v", err)
	}
	c.args = append(c.args, "-vpn-tls-cert="+filepath.Join(dir, "override.pem"))
	c.overrides = []string{"vpn-tls-cert"}
	if err := c.validateServerVPN(fields, true); err == nil || !strings.Contains(err.Error(), "override.pem") {
		t.Fatalf("CLI override ignored: %v", err)
	}
	if err := c.validateServerVPN(fields, false); err == nil || !strings.Contains(err.Error(), "override.pem") {
		t.Fatalf("full validation must check certificates while accounts are deferred: %v", err)
	}
	for target, source := range map[string]string{"override.pem": "server-a.pem", "draft.key": "server-a.key"} {
		data, err := os.ReadFile(filepath.Join("../../samples/mesh-default", source))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, target), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.validateServerVPN(fields, false); err != nil {
		t.Fatalf("valid certificates must allow deferred server accounts: %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != content {
		t.Fatal("preflight modified config")
	}
}

func TestMeshActivationDoesNotRequireUnrelatedVPNInitialization(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.cf")
	members := filepath.Join(dir, "members.json")
	raw := `[{"id":"server-a","ip":"10.77.0.1","pool":"10.77.0.64/26","endpoint":"192.0.2.10:8447"}]`
	if err := os.WriteFile(members, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	base, err := filepath.Abs("../../samples/mesh-default")
	if err != nil {
		t.Fatal(err)
	}
	access := filepath.Join(dir, "access.json")
	if err := os.WriteFile(access, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	content := "vpn-mesh-access-file = " + access + "\nvpn-mode = disabled\nvpn-mesh-enabled = true\nvpn-mesh-node-id = server-a\nvpn-mesh-members-file = " + members + "\nvpn-mesh-ca = " + filepath.Join(base, "mesh-ca.pem") + "\nvpn-mesh-cert = " + filepath.Join(base, "server-a.pem") + "\nvpn-mesh-key = " + filepath.Join(base, "server-a.key") + "\nvpn-key-file = missing-shared.key\nvpn-accounts-file = missing-accounts.json\nvpn-tls-cert = missing-vpn.pem\nvpn-tls-key = missing-vpn.key\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	c := &controller{role: "server", path: path, original: appFlags("server"), args: []string{"-config", path}}
	if err := c.validateVPNMesh(path); err != nil {
		t.Fatal("mesh depends on VPN access initialization", err)
	}
	bad := strings.Replace(content, filepath.Join(base, "server-a.pem"), filepath.Join(dir, "missing-mesh.pem"), 1)
	if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	err = c.validateVPNMesh(path)
	var invalid *vpn.ValidationError
	if !errors.As(err, &invalid) || len(invalid.Fields) != 1 || invalid.Fields[0] != "vpn-mesh-cert" {
		t.Fatalf("certificate error lacks exact field: %v", err)
	}
	if err := os.WriteFile(path, []byte(content+"vpn-mesh-udp-listen = 0.0.0.0:8447\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err = c.validateVPNMesh(path)
	if !errors.As(err, &invalid) || !slices.Contains(invalid.Fields, "vpn-mesh-udp-listen") {
		t.Fatalf("listener conflict not located: %v", err)
	}
}
