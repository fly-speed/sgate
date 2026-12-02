package admin

import (
	"errors"
	"os"
	"sgate/internal/vpn"
	"strings"
	"testing"
)

func TestVPNFieldsSaveIndependentlyDuringInitialization(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			h, cfg := adminFixture(t)
			h.view.Role = role
			if err := os.WriteFile(h.view.AppConfigPath, []byte("vpn-mode = both\n"), 0600); err != nil {
				t.Fatal(err)
			}
			calls := 0
			h.view.Validate = func(string) error {
				calls++
				return &vpn.ValidationError{Fields: []string{"vpn-key-file"}, Message: "missing unrelated VPN key"}
			}
			h.view.ValidateVPNMesh = func(string) error {
				return &vpn.ValidationError{Fields: []string{"vpn-mesh-members-file"}, Message: "member file is missing"}
			}
			cookie, csrf := setupAccount(t, h, cfg)
			edit := func(key, value string, code int) {
				t.Helper()
				view := object(t, request(h, "GET", "/api/config", nil, cookie, "", ""))
				w := request(h, "PUT", "/api/config", map[string]any{"revision": view["revision"], "fields": map[string]string{key: value}}, cookie, csrf, "")
				if w.Code != code {
					t.Fatal(key, w.Code, w.Body.String())
				}
			}
			fields := map[string]string{"vpn-key-file": "not-created-yet.key", "vpn-network": "10.77.0.0/16", "vpn-mtu": "1400"}
			if role == "server" {
				for k, v := range map[string]string{"vpn-tls-cert": "future.pem", "vpn-tls-key": "future.key", "vpn-mesh-node-id": "server-a", "vpn-mesh-members-file": "future.json", "vpn-mesh-ca": "future-ca.pem", "vpn-mesh-cert": "future-node.pem", "vpn-mesh-key": "future-node.key", "vpn-mesh-listen": "0.0.0.0:9447", "vpn-turn-listen": "0.0.0.0:3478", "vpn-turn-min-port": "65000", "vpn-turn-max-port": "1000"} {
					fields[k] = v
				}
			} else {
				fields["vpn-server"] = "quic://vpn.example.com:8444/vpn"
				fields["vpn-tls-ca"] = "future-ca.pem"
				fields["vpn-ice-policy"] = "relay"
			}
			for key, value := range fields {
				edit(key, value, 200)
			}
			if calls != 0 {
				t.Fatal("draft invoked whole-config validation")
			}
			current, _ := os.ReadFile(h.view.AppConfigPath)
			if role == "server" && !strings.Contains(string(current), `vpn-mesh-enabled = "false"`) {
				t.Fatal("saving ID implicitly enabled mesh")
			}
			edit("vpn-mtu", "12", 400)
			if role == "server" {
				edit("vpn-turn-public-ip", "192.0.2.1,198.51.100.1", 400)
			}
			after, _ := os.ReadFile(h.view.AppConfigPath)
			if string(after) != string(current) {
				t.Fatal("invalid scalar changed configuration")
			}
			if role == "server" {
				edit("vpn-mesh-enabled", "true", 400)
				after, _ = os.ReadFile(h.view.AppConfigPath)
				if string(after) != string(current) {
					t.Fatal("failed mesh activation changed configuration")
				}
				edit("vpn-mesh-members-file", "fixed-later.json", 200)
			}
			view := object(t, request(h, "GET", "/api/config", nil, cookie, "", ""))
			w := request(h, "PUT", "/api/config", map[string]any{"revision": view["revision"], "fields": map[string]string{}, "apply": true}, cookie, csrf, "")
			if w.Code != 400 || calls != 1 {
				t.Fatal("apply skipped complete validation", w.Code, calls)
			}
		})
	}
}

func TestVPNDraftIsSavedWhenLiveUpdateIsUnavailable(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	h.view.LiveFields = vpn.LiveFields("server")
	h.view.ApplyLive = func([]string) error { return errors.New("VPN not initialized") }
	h.view.VPNRestartPending = func() (bool, bool, error) { return false, false, nil }
	h.view.Validate = func(string) error { t.Fatal("draft must not validate other settings"); return nil }
	cookie, csrf := setupAccount(t, h, cfg)
	view := object(t, request(h, "GET", "/api/config", nil, cookie, "", ""))
	w := request(h, "PUT", "/api/config", map[string]any{"revision": view["revision"], "fields": map[string]string{"vpn-noise-rate": "8K"}}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	result := object(t, w)
	if result["requires_restart"] != true || len(result["live_deferred"].([]any)) != 1 {
		t.Fatal(result)
	}
	saved, _ := os.ReadFile(h.view.AppConfigPath)
	if !strings.Contains(string(saved), `vpn-noise-rate = "8K"`) {
		t.Fatal("live failure rolled back draft")
	}
	view = object(t, request(h, "GET", "/api/config", nil, cookie, "", ""))
	if view["requires_restart"] != true || len(view["vpn_restart_fields"].([]any)) != 1 {
		t.Fatal("pending live value lost", view["vpn_restart_fields"])
	}
	h.view.ApplyLive = func([]string) error { return nil }
	w = request(h, "PUT", "/api/config", map[string]any{"revision": view["revision"], "fields": map[string]string{"vpn-noise-rate": "16K"}}, cookie, csrf, "")
	if w.Code != 200 || len(h.vpnLiveDeferred) != 0 {
		t.Fatal("live recovery did not clear deferred state", w.Code)
	}
}

func TestVPNActivationErrorsKeepFieldLocationsAcrossApplyAndRestart(t *testing.T) {
	h, cfg := adminFixture(t)
	h.view.Role = "server"
	cookie, csrf := setupAccount(t, h, cfg)
	invalid := &vpn.ValidationError{Fields: []string{"vpn-mesh-cert"}, Message: "组网证书身份与节点 ID 不匹配"}
	h.view.Validate = func(string) error { return nil }
	h.view.Apply = func() error { return invalid }
	h.view.RestartVPN = func() error { return invalid }
	h.view.ControlVPN = func(bool) error { return invalid }
	view := object(t, request(h, "GET", "/api/config", nil, cookie, "", ""))
	original, _ := os.ReadFile(h.view.AppConfigPath)
	w := request(h, "PUT", "/api/config", map[string]any{"revision": view["revision"], "fields": map[string]string{"vpn-mesh-cert": "next.pem"}, "apply": true}, cookie, csrf, "")
	if w.Code != 400 || object(t, w)["field_errors"].(map[string]any)["vpn-mesh-cert"] == nil {
		t.Fatal("apply lost field location", w.Code, w.Body.String())
	}
	restored, _ := os.ReadFile(h.view.AppConfigPath)
	if string(restored) != string(original) {
		t.Fatal("failed apply changed config")
	}
	h.view.Apply = nil
	view = object(t, request(h, "GET", "/api/config", nil, cookie, "", ""))
	w = request(h, "PUT", "/api/config", map[string]any{"revision": view["revision"], "fields": map[string]string{"vpn-mesh-cert": "next.pem"}}, cookie, csrf, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	revision := object(t, w)["revision"]
	for _, path := range []string{"/api/vpn-restart", "/api/vpn-start"} {
		w = request(h, "POST", path, map[string]any{"revision": revision}, cookie, csrf, "")
		if w.Code != 400 || object(t, w)["field_errors"].(map[string]any)["vpn-mesh-cert"] == nil {
			t.Fatal("activation lost field location", path, w.Code, w.Body.String())
		}
	}
}
