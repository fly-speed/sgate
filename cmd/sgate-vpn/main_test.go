package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUDPP2PCLIRejectsMissingCABeforeOpeningTUN(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "missing-ca.pem")
	if err := os.WriteFile(key, []byte(strings.Repeat("01", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"-role", "client", "-server", "udp://127.0.0.1:8445/vpn", "-peer-mode", "auto", "-tls-ca", ca, "-key-file", key, "-manage-network=false"})
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != ca || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing auxiliary CA validation before TUN: %v", err)
	}
}

func TestVPNOptionsConfigAndCLIOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn.conf")
	if err := os.WriteFile(path, []byte("role = server\nlisten = 127.0.0.1:8444\nmanage-network = false\nmtu = 1200\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parse([]string{"-config", path, "-mtu", "1280"})
	if err != nil || got.role != "server" || got.manage || got.mtu != 1280 {
		t.Fatal(got, err)
	}
	if _, err := parse([]string{"-role", "unknown"}); err == nil {
		t.Fatal("unknown role allowed")
	}
	if err := os.WriteFile(path, []byte("mtu = 1200\nmtu = 1280\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parse([]string{"-config", path}); err == nil {
		t.Fatal("duplicate config accepted")
	}
}

func TestVPNClientToClientOption(t *testing.T) {
	defaults, err := parse(nil)
	if err != nil || defaults.clientToClient {
		t.Fatal("client communication enabled by default", err)
	}
	path := filepath.Join(t.TempDir(), "vpn.conf")
	if err := os.WriteFile(path, []byte("role = server\nallow-client-to-client = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	enabled, err := parse([]string{"-config", path})
	if err != nil || !enabled.clientToClient {
		t.Fatal(enabled, err)
	}
	disabled, err := parse([]string{"-config", path, "-allow-client-to-client=false"})
	if err != nil || disabled.clientToClient {
		t.Fatal(disabled, err)
	}
}

func TestMeshAccessFileConfigPathAndOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vpn.cf")
	if err := os.WriteFile(path, []byte("mesh-access-file = inbound.json\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parse([]string{"-config", path})
	if err != nil || got.meshAccess != filepath.Join(dir, "inbound.json") {
		t.Fatal(got.meshAccess, err)
	}
	got, err = parse([]string{"-config", path, "-mesh-access-file", "/tmp/override.json"})
	if err != nil || got.meshAccess != "/tmp/override.json" {
		t.Fatal(got.meshAccess, err)
	}
}
