package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"sgate/internal/cli"
	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

// Profiles reference ordinary VPN files so the account editor and VPN loader
// always use the same credentials. Never serialize this structure to the Web.
type vpnProfile struct {
	Options                                         map[string]string `json:",omitempty"`
	ID, Name, Server, Network, KeyFile, Credentials string
	RequireAccount                                  bool
	CA                                              string
	SkipVerify                                      *bool
	PeerSkipVerify                                  bool
}

func (p vpnProfile) edits() map[string]string {
	edits := map[string]string{
		"vpn-peer-skip-verify": strconv.FormatBool(p.PeerSkipVerify),
		"vpn-tls-ca":           p.CA, "vpn-tls-skip-verify": strconv.FormatBool(p.SkipVerify != nil && *p.SkipVerify),
		"vpn-server": p.Server, "vpn-network": p.Network, "vpn-key-file": p.KeyFile,
		"vpn-credentials-file": p.Credentials, "vpn-require-account": strconv.FormatBool(p.RequireAccount),
	}
	for _, k := range profileVPNKeys {
		if v, ok := p.Options[k]; ok {
			edits[k] = v
		}
	}
	return edits
}

// The P2P exception is independent of the relay-mode TLS preference.
func profileP2PEnabled(config []byte, draft map[string]string) bool {
	mode, ok := draft["vpn-peer-mode"]
	if !ok {
		fields, _ := configFields(string(config))
		for _, f := range fields {
			if f.Key == "vpn-peer-mode" {
				mode = f.Value
			}
		}
	}
	return mode == "auto"
}

func (p vpnProfile) effectiveEdits(config []byte, draft map[string]string) map[string]string {
	edits := p.edits()
	// Explicit wizard choices take precedence over the saved profile.
	for _, k := range profileVPNKeys {
		if _, ok := draft[k]; ok {
			delete(edits, k)
		}
	}
	p2p := profileP2PEnabled(config, draft)
	if mode, ok := edits["vpn-peer-mode"]; ok {
		p2p = mode == "auto"
	}
	if p2p {
		if value, ok := draft["vpn-peer-skip-verify"]; ok {
			edits["vpn-peer-skip-verify"] = value
		}
	}
	if p2p && edits["vpn-peer-skip-verify"] != "true" && !strings.HasPrefix(strings.ToLower(p.Server), "udp://") {
		edits["vpn-tls-skip-verify"] = "false"
	}
	return edits
}

func currentProfile(config []byte) (vpnProfile, error) {
	fields, err := configFields(string(config))
	if err != nil {
		return vpnProfile{}, err
	}
	skip := true
	p := vpnProfile{SkipVerify: &skip}
	for _, setting := range vpn.Settings("client") {
		if setting.Key == "vpn-network" {
			p.Network = setting.Default
			break
		}
	}
	for _, f := range fields {
		switch f.Key {
		case "vpn-peer-skip-verify":
			p.PeerSkipVerify, _ = strconv.ParseBool(f.Value)
		case "vpn-tls-ca":
			p.CA = f.Value
		case "vpn-tls-skip-verify":
			skip, _ = strconv.ParseBool(f.Value)
		case "vpn-network":
			p.Network = f.Value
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
	var in vpnProfileInput
	if r.Method == "POST" && !decode(w, r, &in, 16<<10) {
		return
	}
	h.mu.Lock()
	unlock := h.mu.Unlock
	defer func() { unlock() }()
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
	store, err := h.readVPNProfiles(config)
	if err != nil {
		problem(w, 500, err.Error())
		return
	}
	list, active, rev := store.list, store.active, store.revision
	if r.Method == "POST" && rev != in.Revision {
		problem(w, 409, "配置已变化，请刷新列表")
		return
	}
	if r.Method == "GET" {
		items := make([]map[string]any, 0, len(list))
		for i, p := range list {
			account, _ := store.account(p)
			username := account.Username
			items = append(items, map[string]any{"options": p.Options, "peer_skip_verify": p.PeerSkipVerify, "ca": p.CA, "skip_verify": p.SkipVerify, "username": username, "id": p.ID, "name": p.Name, "server": p.Server, "network": p.Network, "active": i == active, "account": p.Credentials != ""})
		}
		reply(w, 200, map[string]any{"revision": rev, "network": store.network, "items": items, "p2p_enabled": profileP2PEnabled(config, nil)})
		return
	}
	idx := slices.IndexFunc(list, func(p vpnProfile) bool { return p.ID == in.ID })
	if in.Action == "test" || in.Action == "edit" || in.Action == "add" {
		var draft vpnProfile
		existing := in.Action == "edit" || (in.Action == "test" && in.ID != "")
		if existing {
			if idx < 0 {
				problem(w, 409, "配置已变化，请刷新列表")
				return
			}
			draft = list[idx]
		}
		key, creds, err := store.prepare(&draft, &in, existing)
		defer clear(key)
		defer clear(creds)
		if err != nil {
			problem(w, 400, err.Error())
			return
		}
		if in.Action == "test" {
			if h.profileOverridden(draft.edits()) {
				problem(w, 409, "命令行已指定 VPN 地址、网段或凭据，无法测试或切换")
				return
			}
			var auth *vpn.ProbeCredentials
			if key != nil || creds != nil {
				if key == nil {
					key, err = cli.LoadKey(store.resolve(draft.KeyFile))
					if err != nil {
						problem(w, 400, "无法读取共享密钥")
						return
					}
					defer clear(key)
				}
				auth = &vpn.ProbeCredentials{Key: key, Username: in.Username, Password: in.Password}
			}
			if auth == nil && h.view.TestVPN == nil || auth != nil && h.view.TestVPNProfile == nil {
				problem(w, 404, "当前服务不支持客户端 VPN 测试")
				return
			}
			// Keep slow network probes outside the configuration lock.
			unlock()
			unlock = func() {}
			h.runVPNProbe(w, r, draft.effectiveEdits(config, nil), auth)
			return
		}
		cleanup, err := store.writeSecrets(&draft, in.Key, creds)
		if err != nil {
			problem(w, 500, "无法保存 VPN 文件")
			return
		}
		if existing {
			list[idx] = draft
			if idx == active {
				if !h.selectVPNProfile(w, config, draft, false, store.commit) {
					cleanup()
				}
				return
			}
		} else {
			store.list = append(list, draft)
		}
		if store.save() != nil {
			cleanup()
			problem(w, 500, "无法保存 VPN 服务器列表")
			return
		}
		reply(w, 200, map[string]any{"ok": true, "id": draft.ID})
		return
	}
	if idx < 0 || idx == active {
		problem(w, 409, "请选择其他 VPN 服务器")
		return
	}
	switch in.Action {
	case "remove":
		// Files may still be referenced by backups or a running tunnel.
		store.list = slices.Delete(list, idx, idx+1)
		err = store.save()
	case "select":
		h.selectVPNProfile(w, config, list[idx], true, func(apply func() error) error {
			if e := store.save(); e != nil {
				return e
			}
			return apply()
		})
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

func (h *Handler) selectVPNProfile(w http.ResponseWriter, config []byte, selected vpnProfile, switching bool, commit func(func() error) error) bool {
	if h.view.RestartVPN == nil {
		problem(w, 409, "当前程序不支持单独重启 VPN，请更新程序。")
		return false
	}
	edits := selected.effectiveEdits(config, nil)
	// Selecting a profile on a new installation enables VPN alongside the proxy.
	// Never change an existing VPN-only or combined runtime.
	if switching && len(selected.Options) > 0 {
		fields, _ := configFields(string(config))
		mode := "disabled"
		for _, field := range fields {
			if field.Key == "vpn-mode" {
				mode = field.Value
			}
		}
		if mode == "disabled" {
			edits["vpn-mode"] = "both"
		}
	}
	if h.profileOverridden(edits) {
		problem(w, 409, "命令行已指定 VPN 地址、网段或凭据，无法测试或切换")
		return false
	}
	if err := validateVPNDraft(edits, "client"); err != nil {
		problem(w, 400, err.Error())
		return false
	}
	editable, e := prepareVPNConfigEdits(config, edits, "client")
	if e != nil {
		problem(w, 400, e.Error())
		return false
	}
	next, e := updateConfigFields(editable, edits)
	if e != nil {
		problem(w, 400, e.Error())
		return false
	}
	baseline, e := mergeVPNBaseline(h.startupContent, []byte(next))
	if e != nil {
		problem(w, 400, e.Error())
		return false
	}
	err := commit(func() error {
		return persistTunnelAccounts(h.view.AppConfigPath, config, []byte(next), h.view.RestartVPN)
	})
	if err != nil {
		problem(w, 409, err.Error())
		return false
	}
	h.startupContent = baseline
	h.startupRevision = h.restartDigest(baseline)
	h.vpnAccountRestartPending = false
	h.vpnLiveDeferred = nil
	h.vpnRestartAttemptFields = nil
	for key := range edits {
		h.vpnRestartAttemptFields = append(h.vpnRestartAttemptFields, key)
	}
	slices.Sort(h.vpnRestartAttemptFields)
	reply(w, 200, map[string]bool{"ok": true})
	return true
}

func (h *Handler) profileOverridden(edits map[string]string) bool {
	if h.view.Runtime == nil {
		return false
	}
	runtime, _ := h.view.Runtime().(map[string]any)
	overrides, _ := runtime["cli_overrides"].([]string)
	for _, key := range overrides {
		if _, ok := edits[key]; ok {
			return true
		}
	}
	return false
}

type vpnProfileStore struct {
	path, revision, network string
	raw                     []byte
	list                    []vpnProfile
	active                  int
}

func (h *Handler) readVPNProfiles(config []byte) (*vpnProfileStore, error) {
	current, err := currentProfile(config)
	if err != nil {
		return nil, err
	}
	path := h.view.AppConfigPath + ".vpn-profiles.json"
	raw, err := regularRead(path, 1<<20)
	var list []vpnProfile
	if !os.IsNotExist(err) && (err != nil || json.Unmarshal(raw, &list) != nil) {
		return nil, errors.New("无法读取 VPN 服务器列表")
	}
	rev := digest([]byte(digest(config) + digest(raw)))
	// Include existing single-server installations without modifying them on GET.
	// Older profiles shared one subnet. Capture it before switching away.
	for i := range list {
		if list[i].SkipVerify == nil {
			list[i].SkipVerify = current.SkipVerify
			list[i].CA = current.CA
		}
		if list[i].Network == "" {
			list[i].Network = current.Network
		}
	}
	active := -1
	if current.Server != "" {
		for i, p := range list {
			if p.Server == current.Server && p.KeyFile == current.KeyFile && p.Credentials == current.Credentials {
				active = i
				list[i].Network = current.Network
				list[i].RequireAccount = current.RequireAccount
				list[i].PeerSkipVerify = current.PeerSkipVerify
				list[i].CA = current.CA
				list[i].SkipVerify = current.SkipVerify
				break
			}
		}
		if active < 0 {
			// Stable until the initial single-server config is saved to the list.
			current.ID = "current-" + digest(config)
			current.Name = current.Server
			active = len(list)
			list = append(list, current)
		}
	}

	// Once a package introduces a per-server preference, remember the current
	// value for the other servers so switching back restores their settings.
	scoped := map[string]string{}
	for _, profile := range list {
		for _, key := range profileVPNKeys {
			if _, ok := profile.Options[key]; ok {
				scoped[key] = ""
			}
		}
	}
	if len(scoped) > 0 {
		for _, setting := range vpn.Settings("client") {
			if _, ok := scoped[setting.Key]; ok {
				scoped[setting.Key] = setting.Default
			}
		}
		fields, _ := configFields(string(config))
		for _, field := range fields {
			if _, ok := scoped[field.Key]; ok {
				scoped[field.Key] = field.Value
			}
		}
		for i := range list {
			if list[i].Options == nil {
				list[i].Options = map[string]string{}
			}
			for key, value := range scoped {
				// Never copy another server's TURN credentials into a new profile.
				if key == "vpn-ice-servers-file" && i != active {
					if _, ok := list[i].Options[key]; !ok {
						list[i].Options[key] = ""
					}
				} else if _, ok := list[i].Options[key]; !ok || i == active {
					list[i].Options[key] = value
				}
			}
		}
	}
	return &vpnProfileStore{path: path, revision: rev, network: current.Network, raw: raw, list: list, active: active}, nil
}
func (s *vpnProfileStore) save() error {
	return s.commit(func() error { return nil })
}
func (s *vpnProfileStore) commit(apply func() error) error {
	path, raw, list := s.path, s.raw, s.list
	data, e := json.Marshal(list)
	if e != nil || len(data) > 1<<20 {
		return errors.New("服务器列表过大")
	}
	if bytes.Equal(data, raw) {
		return apply()
	}
	if raw == nil {
		if err := exclusiveFile(path, data); err != nil {
			return err
		}
		if err := apply(); err != nil {
			os.Remove(path)
			return err
		}
		return nil
	}
	return persistTunnelAccounts(path, raw, data, apply)
}

type vpnProfileRef struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}

// Resolve a wizard selection under h.mu. Only the server supplies the file
// references and the endpoint that receives these credentials.
func (h *Handler) resolveVPNProfile(config []byte, ref *vpnProfileRef, fields map[string]string) (map[string]string, *vpnProfileStore, error) {
	if h.view.Role != "client" || ref.ID == "" {
		return nil, nil, errors.New("请选择其他 VPN 服务器")
	}
	store, err := h.readVPNProfiles(config)
	if err != nil {
		return nil, nil, err
	}
	if ref.Revision == store.revision {
		for _, p := range store.list {
			if p.ID == ref.ID {
				edits := p.effectiveEdits(config, fields)
				if h.profileOverridden(edits) {
					return nil, nil, errors.New("命令行已指定 VPN 地址、网段或凭据，无法测试或切换")
				}
				return edits, store, nil
			}
		}
	}
	return nil, nil, errors.New("配置已变化，请刷新列表")
}

type vpnProfileInput struct {
	PeerSkipVerify                                                       *bool `json:"peer_skip_verify"`
	CA                                                                   *string
	SkipVerify                                                           *bool `json:"skip_verify"`
	Action, Revision, ID, Name, Server, Network, Key, Username, Password string
}

func (s *vpnProfileStore) resolve(path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(filepath.Dir(s.path), path)
}
func (s *vpnProfileStore) account(p vpnProfile) (tunnel.Account, error) {
	if p.Credentials == "" {
		return tunnel.Account{}, nil
	}
	accounts, e := tunnel.LoadAccounts(s.resolve(p.Credentials))
	if e != nil || len(accounts) != 1 || accounts[0].Disabled {
		return tunnel.Account{}, errors.New("无法读取 VPN 账号")
	}
	return accounts[0], nil
}

func (s *vpnProfileStore) prepare(p *vpnProfile, in *vpnProfileInput, existing bool) ([]byte, []byte, error) {
	if existing && in.Action == "test" && in.Server == "" && in.Network == "" && in.Key == "" && in.Username == "" && in.Password == "" {
		return nil, nil, nil
	}
	if in.SkipVerify != nil {
		p.SkipVerify = in.SkipVerify
	} else if !existing {
		p.SkipVerify = new(bool)
	}
	// Never carry a testing exception to a different endpoint or a newly trusted certificate.
	if p.Server != strings.TrimSpace(in.Server) || (in.CA != nil && strings.TrimSpace(*in.CA) != p.CA) {
		p.PeerSkipVerify = false
	}
	if in.PeerSkipVerify != nil {
		p.PeerSkipVerify = *in.PeerSkipVerify
	}
	if in.CA != nil {
		p.CA = strings.TrimSpace(*in.CA)
		if len(p.CA) > 4095 || strings.ContainsAny(p.CA, "\r\n\x00#") || validateConfigEdit("vpn-tls-ca", p.CA) != nil {
			return nil, nil, errors.New("VPN CA 文件路径无效")
		}
	}
	p.Server = strings.TrimSpace(in.Server)
	p.Network = strings.TrimSpace(in.Network)
	if p.Server == "" || strings.ContainsAny(p.Server, "?#") || len(p.Server) > 2048 || validateConfigEdit("vpn-server", p.Server) != nil {
		return nil, nil, errors.New("VPN 服务器地址无效")
	}
	if p.Network == "" || validateVPNDraft(map[string]string{"vpn-network": p.Network}, "client") != nil {
		return nil, nil, errors.New("请填写规范的 IPv4 VPN 子网（/16 至 /30）")
	}
	if in.Action != "test" {
		name := strings.TrimSpace(in.Name)
		if existing && name == "" {
			name = p.Name
		}
		if (!existing && len(s.list) >= 128) || name == "" || (name != p.Name && len(name) > 256) || strings.IndexFunc(name, unicode.IsControl) >= 0 || slices.ContainsFunc(s.list, func(q vpnProfile) bool { return q.ID != p.ID && q.Name == name }) {
			return nil, nil, errors.New("请填写唯一的服务器名称，最多保存 128 项")
		}
		p.Name = name
	}
	in.Key = strings.TrimSpace(in.Key)
	var key, creds []byte
	var err error
	if !existing || in.Key != "" {
		key, err = tunnel.ParseKey(in.Key)
		if err != nil {
			return nil, nil, errors.New("共享密钥必须是 64 个十六进制字符")
		}
	}
	if existing && p.Credentials != "" && (in.Username == "" || in.Password == "") {
		old, e := s.account(*p)
		if e != nil {
			return key, nil, e
		}
		if in.Username == "" {
			in.Username = old.Username
		}
		if in.Password == "" {
			in.Password = old.Password
			if in.Username == old.Username {
				return key, nil, nil
			}
		}
	}
	if in.Username != "" || in.Password != "" {
		creds, err = tunnel.EncodeAccounts([]tunnel.Account{{Username: in.Username, Password: in.Password}})
		if in.Username == "" || in.Password == "" || err != nil {
			return key, creds, errors.New("请填写有效的用户名和密码，或将两项都留空")
		}
	}
	return key, creds, nil
}

// Never overwrite files referenced by other profiles, backups or a running VPN.
func (s *vpnProfileStore) writeSecrets(p *vpnProfile, key string, creds []byte) (func(), error) {
	var created []string
	cleanup := func() {
		for _, path := range created {
			os.Remove(path)
		}
	}
	if key == "" && creds == nil {
		return cleanup, nil
	}
	id, e := randomToken()
	if e != nil {
		return nil, e
	}
	if p.ID == "" {
		p.ID = id
	}
	dir, e := filepath.Abs(filepath.Dir(s.path))
	if e != nil {
		return nil, e
	}
	base := filepath.Join(dir, "vpn-profile-"+id)
	if key != "" {
		p.KeyFile = base + ".key"
		if e := exclusiveFile(p.KeyFile, []byte(key+"\n")); e != nil {
			return nil, e
		}
		created = append(created, p.KeyFile)
	}
	if creds != nil {
		p.Credentials = base + ".json"
		if e := exclusiveFile(p.Credentials, creds); e != nil {
			cleanup()
			return nil, e
		}
		created = append(created, p.Credentials)
	}
	return cleanup, nil
}
