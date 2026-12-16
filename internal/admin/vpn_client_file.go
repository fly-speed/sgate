package admin

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sgate/internal/configfile"
	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

const maxVPNCAFile = 256 << 10

func (h *Handler) importVPNClientFile(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "client" {
		problem(w, 404, "仅客户端支持导入 VPN 文件")
		return
	}
	var input struct {
		Kind    string `json:"kind"`
		Content string `json:"content"`
	}
	if !decode(w, r, &input, 2*maxVPNCAFile+1024) {
		return
	}
	var data []byte
	var pattern string
	switch input.Kind {
	case "key":
		key, err := tunnel.ParseKey(strings.TrimSpace(input.Content))
		if err != nil {
			problem(w, 400, "共享密钥必须是 64 个十六进制字符")
			return
		}
		defer clear(key)
		data = append(hex.AppendEncode(nil, key), '\n')
		defer clear(data)
		pattern = "vpn-client-*.key"
	case "pin":
		var e error
		data, e = vpn.PinnedServerPEM([]byte(input.Content))
		if e != nil || len(data) > maxVPNCAFile {
			problem(w, 400, "无效的服务端证书")
			return
		}
		pattern = "vpn-pin-*.pem"
	case "ice":
		data = []byte(input.Content)
		defer clear(data)
		if vpn.ValidateICEUpload(data) != nil {
			problem(w, 400, "请上传不超过 64 KiB 的 STUN/TURN JSON 数组，检查 urls 和 TURN 账号、密码。")
			return
		}
		pattern = "vpn-ice-*.json"
	case "ca":
		data = []byte(input.Content)
		if len(data) > maxVPNCAFile || !x509.NewCertPool().AppendCertsFromPEM(data) {
			problem(w, 400, "请上传不超过 256 KiB 的 PEM 证书文件")
			return
		}
		pattern = "vpn-ca-*.pem"
	default:
		problem(w, 400, "无效的 VPN 文件类型")
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.readSession(r); err != nil {
		problem(w, 401, "登录已过期，请重新登录")
		return
	}
	// Use a new path so importing a draft cannot replace a running VPN or proxy key.
	dir, err := filepath.Abs(filepath.Dir(h.view.AppConfigPath))
	if err != nil {
		problem(w, 500, "无法保存 VPN 文件")
		return
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		problem(w, 500, "无法保存 VPN 文件")
		return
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
		problem(w, 500, "无法保存 VPN 文件")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, map[string]string{"path": f.Name()})
}

func (h *Handler) vpnCertificate(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "client" {
		problem(w, 404, "仅客户端支持导入 VPN 文件")
		return
	}
	var in struct{ Server string }
	if !decode(w, r, &in, 4096) {
		return
	}
	h.mu.Lock()
	ok := h.authorizeMutation(w, r)
	h.mu.Unlock()
	if !ok {
		return
	}
	if validateConfigEdit("vpn-server", in.Server) != nil || len(in.Server) > 2048 {
		problem(w, 400, "VPN 服务器地址无效")
		return
	}
	select {
	case h.probeGate <- struct{}{}:
		defer func() { <-h.probeGate }()
	default:
		problem(w, 429, "正在进行的连接测试过多，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	fingerprint, content, err := vpn.FetchServerCertificate(ctx, in.Server)
	if err != nil {
		problem(w, 400, "无法获取证书，请检查 TLS 服务、地址与证书有效期。")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, map[string]string{"fingerprint": fingerprint, "content": content})
}
