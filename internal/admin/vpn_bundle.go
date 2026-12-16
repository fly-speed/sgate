package admin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

// Only portable client options are accepted. Never import file paths or general TLS overrides.
const bundleVersion = "sgate-vpn-v1."

// Older clients would silently ignore an embedded ICE file.
const bundleICEVersion = "sgate-vpn-v2."

// A testing exception requires a client that can display it and request consent.
const bundlePeerTestVersion = "sgate-vpn-v3."

var portableVPNKeys = []string{"vpn-peer-mode", "vpn-ice-policy", "vpn-mtu", "vpn-dns", "vpn-ip-whitelist"}

// The path is generated locally and must never be accepted in a package.
var profileVPNKeys = append(slices.Clone(portableVPNKeys), "vpn-ice-servers-file")

type vpnBundleData struct {
	PeerSkipVerify                           bool   `json:"peer_skip_verify,omitempty"`
	ICE                                      []byte `json:",omitempty"`
	Name                                     string
	Options                                  map[string]string
	Server, Network, Username, Password, Key string
	Leaf                                     []byte
}

func sealBundle(b vpnBundleData) (string, string, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return "", "", err
	}
	defer clear(data)
	key := make([]byte, 16)
	defer clear(key)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	g, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return "", "", err
	}
	enc := base64.RawURLEncoding
	version := bundleVersion
	if b.PeerSkipVerify {
		version = bundlePeerTestVersion
	} else if len(b.ICE) > 0 {
		version = bundleICEVersion
	}
	return version + enc.EncodeToString(g.Seal(nil, nil, data, []byte(version))), enc.EncodeToString(key), nil
}

func openBundle(file, code string) (b vpnBundleData, ok bool) {
	enc := base64.RawURLEncoding.Strict()
	key, err := enc.DecodeString(strings.TrimSpace(code))
	defer clear(key)
	version := bundleVersion
	if strings.HasPrefix(file, bundlePeerTestVersion) {
		version = bundlePeerTestVersion
	} else if strings.HasPrefix(file, bundleICEVersion) {
		version = bundleICEVersion
	}
	if err != nil || len(key) != 16 || !strings.HasPrefix(file, version) {
		return
	}
	blob, err := enc.DecodeString(strings.TrimPrefix(file, version))
	if err != nil {
		return
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	g, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return
	}
	data, err := g.Open(nil, nil, blob, []byte(version))
	if err != nil {
		return
	}
	defer clear(data)
	if json.Unmarshal(data, &b) != nil || b.PeerSkipVerify != (version == bundlePeerTestVersion) || b.Username == "" || b.Password == "" || b.Key == "" {
		return
	}
	return b, true
}

func (b vpnBundleData) validate() (*url.URL, error) {
	if len(b.Name) > 256 || strings.IndexFunc(b.Name, unicode.IsControl) >= 0 {
		return nil, errors.New("服务器名称无效")
	}
	for key, v := range b.Options {
		if !slices.Contains(portableVPNKeys, key) || len(v) > 4096 || v == secretMarker || strings.ContainsAny(v, "\r\n\x00") || (v == "" && key != "vpn-dns" && key != "vpn-ip-whitelist") {
			return nil, errors.New("配置包中的客户端参数无效")
		}
	}
	if err := validateVPNDraft(b.Options, "client"); err != nil {
		return nil, err
	}
	if len(b.ICE) > 0 {
		policy := b.Options["vpn-ice-policy"]
		if b.Options["vpn-peer-mode"] != "auto" || (policy != "all" && policy != "relay") || vpn.ValidateBundleICE(b.ICE, policy) != nil {
			return nil, errors.New("请检查 STUN/TURN JSON 和 ICE 策略。仅 TURN 需提供 TURN 地址和凭据，配置包不支持 ca_file。")
		}
	}
	if raw := b.Options["vpn-ip-whitelist"]; raw != "" {
		prefixes, err := vpn.ParseIPWhitelist(raw)
		network, e := netip.ParsePrefix(b.Network)
		if err != nil || e != nil || slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Overlaps(network) }) {
			return nil, errors.New("IP 直连白名单不能与 VPN 子网重叠")
		}
	}
	u, err := url.Parse(b.Server)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "quic" && u.Scheme != "tcp" && u.Scheme != "wss") || u.Path != "/vpn" || strings.ContainsAny(b.Server, "?#") || validateConfigEdit("vpn-server", b.Server) != nil {
		return nil, errors.New("请填写完整的 QUIC、TCP 或 WSS 服务地址（含端口和 /vpn）")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || net.ParseIP(u.Hostname()).IsUnspecified() {
		return nil, errors.New("VPN 服务器地址无效")
	}
	cert, err := x509.ParseCertificate(b.Leaf)
	if err != nil {
		return nil, errors.New("VPN 服务端证书无效")
	}
	if b.PeerSkipVerify {
		if b.Options["vpn-peer-mode"] != "auto" {
			return nil, errors.New("仅在启用 P2P 时可跳过服务端证书校验")
		}
		return u, nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	if _, err = cert.Verify(x509.VerifyOptions{DNSName: u.Hostname(), Roots: pool}); err != nil {
		return nil, errors.New("证书已过期、尚未生效或与服务地址不匹配，请核对证书和地址")
	}
	return u, nil
}

func (h *Handler) vpnBundle(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PeerSkipVerify                                            bool `json:"peer_skip_verify"`
		ConfirmPeerSkip                                           bool `json:"confirm_peer_skip"`
		Action, Revision, Username, Server, File, Code, Name, ICE string
		Options                                                   map[string]string
	}
	if !decode(w, r, &in, 256<<10) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if !h.authorizeMutation(w, r) {
		return
	}
	if in.Action == "export" && h.view.Role == "server" && h.view.ManageVPNAccounts != nil && h.view.VPNExportConfig != nil {
		view, err := h.view.ManageVPNAccounts(nil)
		if err != nil || view.Blocked != "" || view.Revision != in.Revision {
			problem(w, 409, "VPN 账号或配置已变化，请刷新后重试")
			return
		}
		cfg := h.view.VPNExportConfig()
		if cfg == nil || len(cfg.Key) != 32 || cfg.TLS == nil || len(cfg.TLS.Certificates) == 0 || len(cfg.TLS.Certificates[0].Certificate) == 0 {
			problem(w, 409, "请先应用 VPN 监听、共享密钥及证书配置")
			return
		}
		accounts, err := tunnel.LoadAccounts(view.Path)
		if err != nil || !cfg.AccountsMatch(accounts) {
			problem(w, 409, "请先应用最新 VPN 账号配置")
			return
		}
		for _, a := range accounts {
			if a.Username != in.Username || a.Disabled {
				continue
			}
			b := vpnBundleData{PeerSkipVerify: in.PeerSkipVerify, ICE: []byte(in.ICE), Name: strings.TrimSpace(in.Name), Options: in.Options, Server: strings.TrimSpace(in.Server), Network: cfg.Network.String(), Username: a.Username, Password: a.Password, Key: hex.EncodeToString(cfg.Key), Leaf: cfg.TLS.Certificates[0].Certificate[0]}
			u, err := b.validate()
			if err != nil {
				problem(w, 400, err.Error())
				return
			}
			allowed := cfg.AllowClientToClient
			if cfg.Live != nil {
				allowed = cfg.Live.Snapshot().AllowClientToClient
			}
			if b.Options["vpn-peer-mode"] == "auto" && (cfg.PeerListen == "" || !allowed) {
				problem(w, 400, "请先在服务端启用客户端互访和 P2P 地址发现监听")
				return
			}
			if u.Scheme == "quic" && cfg.Address == "" || u.Scheme != "quic" && cfg.TCPListen == "" {
				problem(w, 400, "所选协议未开启监听")
				return
			}
			file, code, err := sealBundle(b)
			if err != nil {
				problem(w, 500, "生成配置包失败")
				return
			}
			reply(w, 200, map[string]string{"file": file, "code": code})
			return
		}
		problem(w, 400, "账号不存在或已禁用")
		return
	}
	if h.view.Role != "client" || (in.Action != "preview" && in.Action != "import") {
		problem(w, 404, "无效的配置包操作")
		return
	}
	b, ok := openBundle(in.File, in.Code)
	if !ok {
		problem(w, 400, "配置包无效或导入码错误")
		return
	}
	u, err := b.validate()
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	if in.Action == "import" && b.PeerSkipVerify && !in.ConfirmPeerSkip {
		problem(w, 400, "请确认此配置包将在 P2P 模式下跳过服务端证书校验")
		return
	}
	config, err := regularRead(h.view.AppConfigPath, 1<<20)
	if err != nil {
		problem(w, 500, "无法读取 VPN 配置")
		return
	}
	store, err := h.readVPNProfiles(config)
	if err != nil || store.revision != in.Revision {
		problem(w, 409, "配置已变化，请重新打开向导。")
		return
	}
	if b.Name == "" {
		b.Name = u.Hostname() + " · " + b.Username
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = b.Name
	}
	p := vpnProfile{Options: b.Options}
	input := vpnProfileInput{PeerSkipVerify: &b.PeerSkipVerify, Action: "add", Name: in.Name, Server: b.Server, Network: b.Network, Key: b.Key, Username: b.Username, Password: b.Password}
	if in.Action == "preview" {
		input.Action = "test"
	}
	key, creds, err := store.prepare(&p, &input, false)
	defer clear(key)
	defer clear(creds)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	if in.Action == "preview" {
		sum := sha256.Sum256(b.Leaf)
		reply(w, 200, map[string]any{"name": b.Name, "peer_skip_verify": b.PeerSkipVerify, "custom_ice": len(b.ICE) > 0, "options": b.Options, "server": b.Server, "network": b.Network, "username": b.Username, "fingerprint": hex.EncodeToString(sum[:])})
		return
	}
	pin, err := vpn.PinnedServerPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Leaf}))
	if err != nil {
		problem(w, 400, "VPN 服务端证书无效")
		return
	}
	cleanup, err := store.writeSecrets(&p, input.Key, creds)
	if err != nil {
		problem(w, 500, "无法保存 VPN 文件")
		return
	}
	p.CA = p.KeyFile + ".pem"
	p.RequireAccount = true
	if exclusiveFile(p.CA, pin) != nil {
		cleanup()
		problem(w, 500, "无法保存 VPN 文件")
		return
	}
	if p.Options["vpn-peer-mode"] == "auto" {
		path := ""
		if len(b.ICE) > 0 {
			path = p.KeyFile + ".ice.json"
			if exclusiveFile(path, b.ICE) != nil {
				cleanup()
				os.Remove(p.CA)
				problem(w, 500, "无法保存 VPN 文件")
				return
			}
		}
		p.Options["vpn-ice-servers-file"] = path
	}
	store.list = append(store.list, p)
	if store.save() != nil {
		if len(b.ICE) > 0 {
			os.Remove(p.KeyFile + ".ice.json")
		}
		cleanup()
		os.Remove(p.CA)
		problem(w, 500, "无法保存 VPN 服务器列表")
		return
	}
	reply(w, 200, map[string]string{"id": p.ID, "name": p.Name})
}
