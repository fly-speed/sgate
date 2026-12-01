package admin

import (
	"errors"
	"fmt"
	"net/http"
	"sgate/internal/vpn"
	"slices"
	"strconv"
	"strings"
)

var meshConfigExamples = map[string]string{
	"vpn-mesh-node-id":       "server-a",
	"vpn-mesh-members-file":  "mesh-members.json",
	"vpn-turn-listen":        "0.0.0.0:3478",
	"vpn-turn-tcp-listen":    "0.0.0.0:3478",
	"vpn-turn-tls-listen":    "0.0.0.0:5349",
	"vpn-turn-public-ip":     "203.0.113.10",
	"vpn-turn-accounts-file": "turn-accounts.json",
	"vpn-mesh-udp-listen":    "0.0.0.0:8448",
	"vpn-mesh-tcp-listen":    "0.0.0.0:8447",
	"vpn-mesh-ca":            "mesh-ca.pem",
	"vpn-mesh-cert":          "server-a.pem",
	"vpn-mesh-key":           "server-a.key",
}

func vpnConfigFields(fields []configField, role string) []configField {
	fields = slices.DeleteFunc(fields, func(f configField) bool {
		return f.Key == "vpn-client-ip" || (role == "server" && vpn.IsLegacyServerFileOption(f.Key))
	})
	known := map[string]bool{}
	legacyMesh := false
	for _, f := range fields {
		known[f.Key] = true
		if f.Key == "vpn-mesh-node-id" && f.Value != "" {
			legacyMesh = true
		}
	}
	for _, s := range vpn.Settings(role) {
		if !known[s.Key] {
			value := s.Default
			if s.Key == "vpn-mesh-enabled" && legacyMesh {
				value = "true"
			}
			fields = append(fields, configField{Key: s.Key, Value: value, Description: s.Description, Group: "独立 VPN", Validation: ruleForConfig(s.Key)})
		}
		if strings.HasPrefix(s.Key, "vpn-mesh-") || strings.HasPrefix(s.Key, "vpn-turn-") {
			for i := range fields {
				if fields[i].Key == s.Key {
					value := s.Default
					fields[i].Default = &value
					fields[i].Example = meshConfigExamples[s.Key]
				}
			}
		}
	}
	return fields
}
func prepareVPNConfigEdits(current []byte, edits map[string]string, role string) ([]byte, error) {
	fields, err := configFields(string(current))
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, f := range fields {
		known[f.Key] = true
	}
	entries := []string{}
	for _, s := range vpn.Settings(role) {
		if _, ok := edits[s.Key]; ok && !known[s.Key] {
			entries = append(entries, "    # VPN configuration managed through the Web interface; see docs/vpn.md.", "    "+s.Key+" = "+strconv.Quote(s.Default))
		}
	}
	if len(entries) == 0 {
		return current, nil
	}
	lines := strings.Split(string(current), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "}" {
			lines = append(lines[:i], append(entries, lines[i:]...)...)
			return []byte(strings.Join(lines, "\n")), nil
		}
	}
	return []byte(string(current) + "\n" + strings.Join(entries, "\n") + "\n"), nil
}

func configuredVPNOnly(content []byte) bool {
	fields, err := configFields(string(content))
	if err != nil {
		return false
	}
	for _, f := range fields {
		if f.Key == "vpn-mode" {
			return f.Value == "only"
		}
	}
	return false
}

func (h *Handler) vpnOnly(content []byte) bool {
	if h.view.Runtime != nil {
		if runtime, ok := h.view.Runtime().(map[string]any); ok {
			if overrides, ok := runtime["cli_overrides"].([]string); ok {
				for _, key := range overrides {
					if key == "vpn-mode" {
						return runtime["vpn_mode"] == "only"
					}
				}
			}
		}
	}
	return configuredVPNOnly(content)
}

func (h *Handler) configValidationProblem(w http.ResponseWriter, err error, content string) {
	message := "配置校验失败：" + err.Error()
	fieldErrors := map[string]string{}
	var invalid *vpn.ValidationError
	if errors.As(err, &invalid) {
		for _, key := range invalid.Fields {
			fieldErrors[key] = invalid.Message
		}
		message = "配置校验失败：" + invalid.Message
	}
	var unsupported interface{ OptionName() string }
	if errors.As(err, &unsupported) {
		other := "client"
		roleName, otherName := "服务端", "客户端"
		if h.view.Role == "client" {
			other = "server"
			roleName, otherName = otherName, roleName
		}
		own, foreign := map[string]bool{}, map[string]bool{}
		for _, s := range vpn.Settings(h.view.Role) {
			own[s.Key] = true
		}
		for _, s := range vpn.Settings(other) {
			if !own[s.Key] {
				foreign[s.Key] = true
			}
		}
		if other == "client" {
			foreign["vpn-client-ip"] = true
		}
		if foreign[unsupported.OptionName()] {
			fields, _ := configFields(content)
			keys := []string{}
			for _, f := range fields {
				if foreign[f.Key] {
					keys = append(keys, f.Key)
				}
			}
			reason := fmt.Sprintf("无法启用 VPN：%s配置包含仅适用于%s的参数：%s。请移除这些参数并使用本端 VPN 配置。", roleName, otherName, strings.Join(keys, ", "))
			fieldErrors["vpn-mode"] = reason
			for _, key := range keys {
				fieldErrors[key] = reason
			}
			message = reason
		}
	}
	reply(w, http.StatusBadRequest, map[string]any{"error": message, "field_errors": fieldErrors})
}
