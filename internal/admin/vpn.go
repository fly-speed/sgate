package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"sgate/internal/vpn"
	"slices"
	"strconv"
	"strings"
)

var meshConfigExamples = map[string]string{
	"vpn-mesh-network":       "10.77.0.64/26",
	"vpn-mesh-ip":            "10.77.0.65",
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
		if strings.HasPrefix(s.Key, "vpn-mesh-") || strings.HasPrefix(s.Key, "vpn-turn-") || s.Key == "vpn-peer-listen" {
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

// VPN drafts are stored without requiring unrelated credentials, files or routes
// to be complete. Only an explicit enabled mesh switch triggers a mesh preflight.
func vpnOnlyEdits(fields map[string]string) bool {
	if len(fields) == 0 {
		return false
	}
	for key := range fields {
		if !strings.HasPrefix(key, "vpn-") {
			return false
		}
	}
	return true
}
func validateVPNDraft(fields map[string]string, role string) error {
	allowed := map[string]bool{}
	for _, setting := range vpn.Settings(role) {
		allowed[setting.Key] = true
	}
	for key, value := range fields {
		if !strings.HasPrefix(key, "vpn-") {
			continue
		}
		var err error
		if !allowed[key] {
			err = errors.New("当前角色不支持此 VPN 参数")
		} else if value != secretMarker {
			err = validateConfigEdit(key, value)
		}
		if err == nil && value != "" && value != secretMarker {
			switch key {
			case "vpn-network":
				prefix, e := netip.ParsePrefix(value)
				if e != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 16 || prefix.Bits() > 30 {
					err = errors.New("需要规范的 IPv4 /16～/30 网段")
				}
			case "vpn-routes":
				for _, raw := range strings.Split(value, ",") {
					prefix, e := netip.ParsePrefix(strings.TrimSpace(raw))
					if e != nil || !prefix.Addr().Is4() {
						err = errors.New("需要逗号分隔的 IPv4 路由网段")
						break
					}
				}
			case "vpn-dns":
				for _, raw := range strings.Split(value, ",") {
					ip, e := netip.ParseAddr(strings.TrimSpace(raw))
					if e != nil || !ip.Is4() {
						err = errors.New("需要有效的 IPv4 地址")
						break
					}
				}
			case "vpn-turn-public-ip":
				ip, e := netip.ParseAddr(value)
				if e != nil || !ip.Is4() {
					err = errors.New("需要有效的 IPv4 地址")
				}
			case "vpn-ip-whitelist":
				_, err = vpn.ParseIPWhitelist(value)
			case "vpn-mesh-node-id":
				if !regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`).MatchString(value) || len(value) > 253 {
					err = errors.New("节点 ID 须为小写 DNS 名称，长度不超过 253 字节")
				}
			}
		}
		if err != nil {
			return &vpn.ValidationError{Fields: []string{key}, Message: key + "：" + err.Error()}
		}
	}
	return nil
}

// Freeze the displayed legacy enable state when a mesh parameter is first saved,
// so filling an ID while the visible switch is off cannot implicitly enable mesh.
func pinMeshSwitch(current []byte, fields map[string]string, role string) error {
	if role != "server" {
		return nil
	}
	mesh := false
	for key := range fields {
		mesh = mesh || strings.HasPrefix(key, "vpn-mesh-")
	}
	if !mesh {
		return nil
	}
	if _, explicit := fields["vpn-mesh-enabled"]; explicit {
		return nil
	}
	existing, err := configFields(string(current))
	if err != nil {
		return err
	}
	legacy := false
	for _, field := range existing {
		if field.Key == "vpn-mesh-enabled" {
			return nil
		}
		if field.Key == "vpn-mesh-node-id" && field.Value != "" {
			legacy = true
		}
	}
	fields["vpn-mesh-enabled"] = strconv.FormatBool(legacy)
	return nil
}
