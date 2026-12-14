package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"sgate/internal/tunnel"
)

// Profiles reference ordinary VPN files so the account editor and VPN loader
// always use the same credentials. Never serialize this structure to the Web.
type vpnProfile struct {
	ID, Name, Server, KeyFile, Credentials string
	RequireAccount                         bool
}

func (p vpnProfile) edits() map[string]string {
	return map[string]string{"vpn-server": p.Server, "vpn-key-file": p.KeyFile,
		"vpn-credentials-file": p.Credentials, "vpn-require-account": strconv.FormatBool(p.RequireAccount)}
}

func currentProfile(config []byte) (vpnProfile, error) {
	fields, err := configFields(string(config))
	if err != nil {
		return vpnProfile{}, err
	}
	var p vpnProfile
	for _, f := range fields {
		switch f.Key {
		case "vpn-server":
			p.Server = f.Value
		case "vpn-key-file":
			p.KeyFile = f.Value
		case "vpn-credentials-file":
			p.Credentials = f.Value
		case "vpn-require-account":
			p.RequireAccount, _ = strconv.ParseBool(f.Value)
		}
	}
	return p, nil
}

func (h *Handler) vpnProfiles(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "client" {
		problem(w, 404, "仅客户端支持 VPN 服务器列表")
		return
	}
	var in struct{ Action, Revision, ID, Name, Server, Key, Username, Password string }
	if r.Method == "POST" && !decode(w, r, &in, 16<<10) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Method == "GET" {
		if _, err := h.readSession(r); err != nil {
			problem(w, 401, "登录已过期，请重新登录")
			return
		}
	} else if !h.authorizeMutation(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	config, err := regularRead(h.view.AppConfigPath, 1<<20)
	if err != nil {
		problem(w, 500, "无法读取 VPN 配置")
		return
	}
	current, err := currentProfile(config)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	path := h.view.AppConfigPath + ".vpn-profiles.json"
	raw, err := regularRead(path, 1<<20)
	var list []vpnProfile
	if !os.IsNotExist(err) && (err != nil || json.Unmarshal(raw, &list) != nil) {
		problem(w, 500, "无法读取 VPN 服务器列表")
		return
	}
	rev := digest([]byte(digest(config) + digest(raw)))
	if r.Method == "POST" && rev != in.Revision {
		problem(w, 409, "配置已变化，请刷新列表")
		return
	}
	// Include existing single-server installations without modifying them on GET.
	active := -1
	if current.Server != "" {
		for i, p := range list {
			if p.Server == current.Server && p.KeyFile == current.KeyFile && p.Credentials == current.Credentials {
				active = i
				list[i].RequireAccount = current.RequireAccount
				break
			}
		}
		if active < 0 {
			current.ID, err = randomToken()
			if err != nil {
				problem(w, 500, "无法生成服务器标识")
				return
			}
			current.Name = current.Server
			active = len(list)
			list = append(list, current)
		}
	}
	if r.Method == "GET" {
		items := make([]map[string]any, 0, len(list))
		for i, p := range list {
			items = append(items, map[string]any{"id": p.ID, "name": p.Name, "server": p.Server, "active": i == active, "account": p.Credentials != ""})
		}
		reply(w, 200, map[string]any{"revision": rev, "items": items})
		return
	}
	idx := slices.IndexFunc(list, func(p vpnProfile) bool { return p.ID == in.ID })
	if in.Action != "add" && (idx < 0 || idx == active) {
		problem(w, 409, "请选择其他 VPN 服务器")
		return
	}
	save := func() error {
		data, e := json.Marshal(list)
		if e != nil || len(data) > 1<<20 {
			return errors.New("服务器列表过大")
		}
		if raw == nil {
			return exclusiveFile(path, data)
		}
		return persistTunnelAccounts(path, raw, data, func() error { return nil })
	}
	switch in.Action {
	case "add":
		name, server := strings.TrimSpace(in.Name), strings.TrimSpace(in.Server)
		if len(list) >= 128 || name == "" || len(name) > 256 || strings.IndexFunc(name, unicode.IsControl) >= 0 || slices.ContainsFunc(list, func(p vpnProfile) bool { return p.Name == name }) {
			problem(w, 400, "请填写唯一的服务器名称，最多保存 128 项")
			return
		}
		if server == "" || strings.ContainsAny(server, "?#") || len(server) > 2048 || validateConfigEdit("vpn-server", server) != nil {
			problem(w, 400, "VPN 服务器地址无效")
			return
		}
		key := strings.TrimSpace(in.Key)
		parsed, parseErr := tunnel.ParseKey(key)
		clear(parsed)
		if parseErr != nil {
			problem(w, 400, "共享密钥必须是 64 个十六进制字符")
			return
		}
		var creds []byte
		if in.Username != "" || in.Password != "" {
			creds, err = tunnel.EncodeAccounts([]tunnel.Account{{Username: in.Username, Password: in.Password}})
			if err != nil || in.Username == "" || in.Password == "" {
				problem(w, 400, "请填写有效的用户名和密码，或将两项都留空")
				return
			}
		}
		id, e := randomToken()
		dir, dirErr := filepath.Abs(filepath.Dir(path))
		if e != nil || dirErr != nil {
			problem(w, 500, "无法生成服务器标识")
			return
		}
		base := filepath.Join(dir, "vpn-profile-"+id)
		p := vpnProfile{ID: id, Name: name, Server: server, KeyFile: base + ".key"}
		if exclusiveFile(p.KeyFile, []byte(key+"\n")) != nil {
			problem(w, 500, "无法保存 VPN 文件")
			return
		}
		if creds != nil {
			p.Credentials = base + ".json"
			if exclusiveFile(p.Credentials, creds) != nil {
				os.Remove(p.KeyFile)
				problem(w, 500, "无法保存 VPN 文件")
				return
			}
		}
		list = append(list, p)
		if err = save(); err != nil {
			os.Remove(p.KeyFile)
			if p.Credentials != "" {
				os.Remove(p.Credentials)
			}
		}
	case "remove":
		// Files may still be referenced by backups or a running tunnel.
		list = slices.Delete(list, idx, idx+1)
		err = save()
	case "select":
		h.selectVPNProfile(w, config, list[idx], save)
		return
	default:
		problem(w, 400, "无效的服务器操作")
		return
	}
	if err != nil {
		problem(w, 500, "无法保存 VPN 服务器列表")
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

func (h *Handler) selectVPNProfile(w http.ResponseWriter, config []byte, selected vpnProfile, save func() error) {
	if h.view.RestartVPN == nil {
		problem(w, 409, "当前程序不支持单独重启 VPN，请更新程序。")
		return
	}
	edits := selected.edits()
	if h.view.Runtime != nil {
		runtime, _ := h.view.Runtime().(map[string]any)
		overrides, _ := runtime["cli_overrides"].([]string)
		for _, key := range overrides {
			if _, ok := edits[key]; ok {
				problem(w, 409, "命令行已指定 VPN 地址或凭据，无法切换")
				return
			}
		}
	}
	if err := validateVPNDraft(edits, "client"); err != nil {
		problem(w, 400, err.Error())
		return
	}
	editable, e := prepareVPNConfigEdits(config, edits, "client")
	if e != nil {
		problem(w, 400, e.Error())
		return
	}
	next, e := updateConfigFields(editable, edits)
	if e != nil {
		problem(w, 400, e.Error())
		return
	}
	baseline, e := mergeVPNBaseline(h.startupContent, []byte(next))
	if e != nil {
		problem(w, 400, e.Error())
		return
	}
	// Save the previous endpoint before changing any runtime state. RestartVPN
	// prepares all four values before stopping the previous tunnel.
	if err := save(); err != nil {
		problem(w, 500, "无法保存 VPN 服务器列表")
		return
	}

	err := persistTunnelAccounts(h.view.AppConfigPath, config, []byte(next), h.view.RestartVPN)
	if err != nil {
		problem(w, 409, err.Error())
		return
	}
	h.startupContent = baseline
	h.startupRevision = h.restartDigest(baseline)
	h.vpnAccountRestartPending = false
	h.vpnLiveDeferred = nil
	h.vpnRestartAttemptFields = []string{"vpn-server", "vpn-key-file", "vpn-credentials-file", "vpn-require-account"}
	reply(w, 200, map[string]bool{"ok": true})
}
