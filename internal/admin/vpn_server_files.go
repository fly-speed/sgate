package admin

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sgate/internal/configfile"
	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

const maxVPNServerFile = 256 << 10

type vpnServerFile struct {
	LiveApplied bool             `json:"live_applied,omitempty"`
	Path        string           `json:"path"`
	Revision    string           `json:"revision,omitempty"`
	Access      []meshAccessEdit `json:"access,omitempty"`
	MemberKeys  map[string]bool  `json:"member_keys,omitempty"`
	Members     []vpn.MeshMember `json:"members,omitempty"`
	Users       []turnFileUser   `json:"users,omitempty"`
}

func (h *Handler) vpnServerFiles(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "server" || h.view.ServerVPNFilePaths == nil {
		problem(w, 404, "服务端 VPN 文件管理不可用")
		return
	}
	var input struct {
		Members  *[]meshMemberEdit `json:"members,omitempty"`
		Access   *[]meshAccessEdit `json:"access,omitempty"`
		Field    string            `json:"field"`
		Path     string            `json:"path,omitempty"`
		Revision string            `json:"revision"`
		Content  string            `json:"content"`
		Create   bool              `json:"create"`
		Users    *[]turnFileUser   `json:"users,omitempty"`
	}
	if r.Method == http.MethodPut && !decode(w, r, &input, 2*maxVPNServerFile+1024) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	session, err := h.readSession(r)
	if err != nil {
		problem(w, 401, "登录已过期，请重新登录")
		return
	}
	paths, err := h.view.ServerVPNFilePaths()
	if err != nil {
		problem(w, 400, "无法读取服务端 VPN 文件配置")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		if field := r.URL.Query().Get("field"); field != "" {
			if field != "vpn-mesh-members-file" && field != "vpn-turn-accounts-file" && field != "vpn-mesh-access-file" {
				problem(w, 400, "无效的 VPN 文件类型")
				return
			}
			path, ok := paths[field]
			if !ok {
				problem(w, 400, "无效的 VPN 文件类型")
				return
			}
			if draft := r.URL.Query().Get("path"); draft != "" && draft != path {
				if h.vpnDraftFiles[draft] != field {
					problem(w, 409, "VPN 文件或路径已变化，请关闭后重新打开文件管理。")
					return
				}
				path = draft
			}
			file := vpnServerFile{Path: path, Revision: vpnServerFileRevision(path)}
			reveal := r.URL.Query().Get("reveal_key")
			if reveal != "" && (field == "vpn-turn-accounts-file" || file.Revision == "" || r.URL.Query().Get("revision") != file.Revision) {
				problem(w, 409, "VPN 文件或路径已变化，请关闭后重新打开文件管理。")
				return
			}
			if file.Revision != "" {
				raw, e := regularRead(path, maxVPNServerFile)
				if e != nil {
					problem(w, 400, "无法读取 VPN 配置文件")
					return
				}
				defer clear(raw)
				if reveal != "" && digest([]byte(path+":"+digest(raw))) != file.Revision {
					problem(w, 409, "VPN 文件或路径已变化，请关闭后重新打开文件管理。")
					return
				}
				if field == "vpn-mesh-members-file" {
					file.Members, e = vpn.DecodeMeshMembers(raw)
					for i := range file.Members {
						if file.Members[i].Key != "" {
							if file.MemberKeys == nil {
								file.MemberKeys = map[string]bool{}
							}
							file.MemberKeys[file.Members[i].ID] = true
							if file.Members[i].ID != reveal {
								file.Members[i].Key = ""
							}
						}
					}
				} else if field == "vpn-mesh-access-file" {
					var grants []vpn.MeshAccessGrant
					grants, e = vpn.DecodeMeshAccess(raw)
					for _, g := range grants {
						row := meshAccessEdit{ID: g.ID, IP: g.IP, Relay: g.Relay, HasKey: true}
						if g.ID == reveal {
							row.Key = g.Key
						}
						file.Access = append(file.Access, row)
					}
				} else {
					var users map[string]string
					users, e = vpn.DecodeTURNAccounts(raw)
					for name := range users {
						file.Users = append(file.Users, turnFileUser{Username: name, HasPassword: true})
					}
					sort.Slice(file.Users, func(i, j int) bool { return file.Users[i].Username < file.Users[j].Username })
				}
				if e != nil {
					problem(w, 400, "VPN JSON 文件格式或条目无效")
					return
				}
			} else if path != "" {
				if _, e := os.Lstat(path); !os.IsNotExist(e) {
					problem(w, 400, "无法读取 VPN 配置文件")
					return
				}
			}
			reply(w, 200, file)
			return
		}
		files := make(map[string]vpnServerFile, len(paths))
		for field, path := range paths {
			revision := vpnServerFileRevision(path)
			if field == "vpn-tls-cert" || field == "vpn-tls-key" {
				if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
					path = ""
				}
			}
			files[field] = vpnServerFile{Path: path, Revision: revision}
		}
		reply(w, 200, files)
		return
	}
	path := paths[input.Field]
	if input.Path != "" && input.Path != path {
		if h.vpnDraftFiles[input.Path] != input.Field {
			problem(w, 409, "VPN 文件或路径已变化，请关闭后重新打开文件管理。")
			return
		}
		path = input.Path
	}
	current := vpnServerFileRevision(path)
	creating := input.Create && (input.Field == "vpn-tls-cert" || input.Field == "vpn-tls-key" || managedVPNFile(input.Field))
	if (creating && current != "") || (!creating && current == "") || current != input.Revision {
		if managedVPNFile(input.Field) {
			problem(w, 409, "VPN 文件或路径已变化，请关闭后重新打开文件管理。")
		} else {
			problem(w, 409, "VPN 文件或路径已变化，或文件不可覆盖，请重新打开向导")
		}
		return
	}
	if input.Members != nil || input.Access != nil {
		if input.Content != "" || input.Users != nil {
			problem(w, 400, "无效的 VPN 文件类型")
			return
		}
		data, e := encodeMeshFile(input.Field, input.Members, input.Access, path, current != "")
		if e != nil {
			problem(w, 400, "组网 KEY 无效或原 KEY 已变化，请重新打开文件管理。")
			return
		}
		defer clear(data)
		input.Content = string(data)
	}
	if input.Users != nil {
		if input.Field != "vpn-turn-accounts-file" || input.Content != "" {
			problem(w, 400, "无效的 VPN 文件类型")
			return
		}
		content, e := encodeTURNFileUsers(*input.Users, path, current != "")
		if e != nil {
			problem(w, 400, "TURN 账号无效：账号不可重复，密码须为 12～1024 字节")
			return
		}
		input.Content = string(content)
		defer clear(content)
	}
	data, message := validateVPNServerFile(input.Field, input.Content)
	if message != "" {
		problem(w, 400, message)
		return
	}
	defer clear(data)
	var before []byte
	if (input.Field == "vpn-mesh-members-file" || input.Field == "vpn-mesh-access-file") && current != "" {
		before, _ = regularRead(path, maxVPNServerFile)
		defer clear(before)
	}
	liveApplied := false
	if creating {
		path, err = h.createVPNServerFile(input.Field, data)
	} else if input.Field == "vpn-mesh-access-file" && h.view.SaveMeshAccess != nil {
		liveApplied, err = h.view.SaveMeshAccess(path, data, func() error { return atomicFile(path, data) })
	} else {
		err = atomicFile(path, data)
	}
	if err != nil {
		if input.Field == "vpn-mesh-access-file" && h.view.SaveMeshAccess != nil {
			problem(w, 400, "保存或在线加载 VPN 文件失败，请检查授权内容、文件权限及服务状态")
		} else {
			problem(w, 500, "无法覆盖服务端 VPN 文件")
		}
		return
	}
	if creating && managedVPNFile(input.Field) {
		if h.vpnDraftFiles == nil {
			h.vpnDraftFiles = make(map[string]string)
		}
		h.vpnDraftFiles[path] = input.Field
	}
	if !liveApplied {
		h.credentialFilesPending = true
	}
	next := digest([]byte(path + ":" + digest(data)))
	logVPNServerFileSave(input.Field, session.Username, r.RemoteAddr, creating, current, next, before, data)
	reply(w, 200, vpnServerFile{Path: path, Revision: next, LiveApplied: liveApplied})
}

// Record successful administrator writes without content, keys, cookies or CSRF
// tokens. Log the transport peer rather than trusting forwarded IP headers.
func logVPNServerFileSave(field, actor, peer string, created bool, previous, next string, before, after []byte) {
	type relayChange struct {
		ID     string `json:"id"`
		Before bool   `json:"before"`
		After  bool   `json:"after"`
	}
	type connectionChange struct {
		ID     string `json:"id"`
		Before string `json:"before"`
		After  string `json:"after"`
	}
	connectionChanges := []connectionChange{}
	changes := []relayChange{}
	oldRelays, newRelays := map[string]bool{}, map[string]bool{}
	if field == "vpn-mesh-access-file" {
		old, oldErr := vpn.DecodeMeshAccess(before)
		current, err := vpn.DecodeMeshAccess(after)
		if err == nil && (created || oldErr == nil) {
			for _, g := range old {
				oldRelays[g.ID] = g.Relay
			}
			for _, g := range current {
				newRelays[g.ID] = g.Relay
			}
		}
	}
	if field == "vpn-mesh-members-file" {
		old, oldErr := vpn.DecodeMeshMembers(before)
		current, err := vpn.DecodeMeshMembers(after)
		if err == nil && (created || oldErr == nil) {
			modes := func(nodes []vpn.MeshMember) map[string]string {
				out := map[string]string{}
				for _, n := range nodes {
					out[n.ID] = "active"
				}
				return out
			}
			oldModes, newModes := modes(old), modes(current)
			for id, next := range newModes {
				prev, ok := oldModes[id]
				if !ok {
					prev = "absent"
				}
				if prev != next {
					connectionChanges = append(connectionChanges, connectionChange{id, prev, next})
				}
			}
			for id, prev := range oldModes {
				if _, ok := newModes[id]; !ok {
					connectionChanges = append(connectionChanges, connectionChange{id, prev, "absent"})
				}
			}
			sort.Slice(connectionChanges, func(i, j int) bool { return connectionChanges[i].ID < connectionChanges[j].ID })

			for _, m := range old {
				oldRelays[m.ID] = m.Relay
			}
			for _, m := range current {
				newRelays[m.ID] = m.Relay
			}
		}
	}
	for id, value := range newRelays {
		if oldRelays[id] != value {
			changes = append(changes, relayChange{id, oldRelays[id], value})
		}
	}
	for id, value := range oldRelays {
		if _, exists := newRelays[id]; !exists && value {
			changes = append(changes, relayChange{id, true, false})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].ID < changes[j].ID })
	record, _ := json.Marshal(struct {
		Event             string             `json:"event"`
		Field             string             `json:"field"`
		Actor             string             `json:"actor"`
		Peer              string             `json:"peer"`
		Created           bool               `json:"created"`
		PreviousRevision  string             `json:"previous_revision"`
		Revision          string             `json:"revision"`
		RelayChanges      []relayChange      `json:"relay_changes"`
		ConnectionChanges []connectionChange `json:"connection_changes"`
	}{"vpn_server_file_saved", field, actor, peer, created, previous, next, changes, connectionChanges})
	log.Printf("admin_audit %s", record)
}

// Imports with no readable configured file get a new private path. The wizard
// saves that path with the rest of its draft when the user applies it.
func (h *Handler) createVPNServerFile(field string, data []byte) (string, error) {
	dir, err := filepath.Abs(filepath.Dir(h.view.AppConfigPath))
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, field+"-*"+vpnFileExtension(field))
	if err != nil {
		return "", err
	}
	if err = configfile.ProtectFile(f); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = configfile.SyncDirectory(dir)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func vpnServerFileRevision(path string) string {
	raw, err := regularRead(path, maxVPNServerFile)
	if err != nil {
		return ""
	}
	defer clear(raw)
	return digest([]byte(path + ":" + digest(raw)))
}

func validateVPNServerFile(field, content string) ([]byte, string) {
	if len(content) > maxVPNServerFile {
		return nil, "文件过大"
	}
	switch field {
	case "vpn-key-file":
		key, err := tunnel.ParseKey(strings.TrimSpace(content))
		if err != nil {
			return nil, "共享密钥必须是 64 个十六进制字符"
		}
		defer clear(key)
		return append(hex.AppendEncode(nil, key), '\n'), ""
	case "vpn-tls-cert", "vpn-mesh-ca", "vpn-mesh-cert":
		data := []byte(content)
		chain := bytes.TrimSpace(data)
		if len(chain) == 0 {
			return nil, "请上传有效的 PEM 证书"
		}
		hasCA := false
		for len(chain) != 0 {
			block, rest := pem.Decode(chain)
			if !bytes.HasPrefix(chain, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" {
				return nil, "请上传有效的 PEM 证书"
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, "请上传有效的 PEM 证书"
			}
			hasCA = hasCA || cert.IsCA
			chain = bytes.TrimSpace(rest)
		}
		if field == "vpn-mesh-ca" && !hasCA {
			return nil, "请上传有效的 CA 证书"
		}
	case "vpn-tls-key", "vpn-mesh-key":
		raw := []byte(content)
		defer clear(raw)
		block, rest := pem.Decode(raw)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			return nil, "请上传有效的未加密 PEM 私钥"
		}
		defer clear(block.Bytes)
		switch block.Type {
		case "PRIVATE KEY":
			if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if _, ok := key.(crypto.Signer); ok {
					return []byte(content), ""
				}
			}
		case "RSA PRIVATE KEY":
			if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return []byte(content), ""
			}
		case "EC PRIVATE KEY":
			if _, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return []byte(content), ""
			}
		}
		return nil, "请上传有效的未加密 PEM 私钥"
	case "vpn-mesh-access-file":
		if _, err := vpn.DecodeMeshAccess([]byte(content)); err != nil {
			return nil, "接入授权无效：请填写唯一节点 ID、实际来源 IPv4 和独立 64 位十六进制 KEY。"
		}
	case "vpn-mesh-members-file":
		if _, err := vpn.DecodeMeshMembers([]byte(content)); err != nil {
			return nil, "主动连接配置无效，请检查节点 ID、endpoints 和 64 位十六进制 KEY，仅允许额外设置 relay。"
		}
	case "vpn-turn-accounts-file":
		if _, err := vpn.DecodeTURNAccounts([]byte(content)); err != nil {
			return nil, "TURN 账号无效：账号不可重复，密码须为 12～1024 字节"
		}
	default:
		return nil, "无效的 VPN 文件类型"
	}
	return []byte(content), ""
}

type turnFileUser struct {
	Username     string `json:"username"`
	Password     string `json:"password,omitempty"`
	KeepPassword bool   `json:"keep_password,omitempty"`
	HasPassword  bool   `json:"has_password,omitempty"`
}

func managedVPNFile(field string) bool {
	switch field {
	case "vpn-mesh-access-file", "vpn-mesh-members-file", "vpn-turn-accounts-file", "vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key":
		return true
	}
	return false
}
func vpnFileExtension(field string) string {
	if field == "vpn-mesh-access-file" || field == "vpn-mesh-members-file" || field == "vpn-turn-accounts-file" {
		return ".json"
	}
	return ".pem"
}
func encodeTURNFileUsers(rows []turnFileUser, path string, existing bool) ([]byte, error) {
	old := map[string]string{}
	if existing {
		raw, e := regularRead(path, maxVPNServerFile)
		if e != nil {
			return nil, e
		}
		defer clear(raw)
		old, e = vpn.DecodeTURNAccounts(raw)
		if e != nil {
			return nil, e
		}
	}
	users := map[string]string{}
	for _, row := range rows {
		if _, ok := users[row.Username]; ok {
			return nil, errors.New("duplicate username")
		}
		password := row.Password
		if row.KeepPassword {
			if password != "" || old[row.Username] == "" {
				return nil, errors.New("missing retained password")
			}
			password = old[row.Username]
		}
		users[row.Username] = password
	}
	data, e := json.Marshal(struct {
		Users map[string]string `json:"users"`
	}{users})
	if e != nil {
		return nil, e
	}
	if _, e = vpn.DecodeTURNAccounts(data); e != nil {
		clear(data)
		return nil, e
	}
	return data, nil
}
