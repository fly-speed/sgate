package admin

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"sgate/internal/buildinfo"
	"sgate/internal/configfile"
	"sgate/internal/proxyconfig"
	"sgate/internal/tunnel"
	"sgate/internal/vpn"
)

const secretMarker = "__SGATE_KEEP_EXISTING_PASSWORD__"

func validateWebDir(dir string) error {
	for _, name := range []string{"index.html", "app.css", "i18n.js", "app.js"} {
		if _, e := regularRead(filepath.Join(dir, name), 1<<20); e != nil {
			return fmt.Errorf("management web-dir requires readable regular files: %s: %w", filepath.Join(dir, name), e)
		}
	}
	return nil
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func problem(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}
func decode(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		problem(w, 415, "需要 application/json 请求")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		problem(w, 400, "请求格式无效或过大")
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		problem(w, 400, "请求只能包含一个 JSON 对象")
		return false
	}
	return true
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if h.view.Role == "client" {
		// 统一尾斜杠，让页面内的相对资源和 API 地址解析到 /admin/ 下。
		if r.URL.Path == "/admin" {
			target := "/admin/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			// 两个入口共用认证、会话和配置处理，不重复创建管理实例。
			http.StripPrefix("/admin", http.HandlerFunc(h.serveHTTP)).ServeHTTP(w, r)
			return
		}
	}
	h.serveHTTP(w, r)
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if h.serveAsset(w, r) {
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	h.migrateSharedCookie(w, r)
	if r.URL.Path == "/api/status" && r.Method == "GET" {
		h.getStatus(w, r)
		return
	}
	if (r.URL.Path == "/api/login" || r.URL.Path == "/api/setup") && r.Method == "POST" {
		h.authenticate(w, r)
		return
	}
	h.mu.Lock()
	s, e := h.readSession(r)
	h.mu.Unlock()
	if e != nil {
		problem(w, 401, "登录已过期，请重新登录")
		return
	}
	if r.Method != "GET" &&
		subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.CSRF)) != 1 {
		problem(w, 403, "请求验证失败，请刷新页面")
		return
	}
	switch {
	case r.URL.Path == "/api/vpn-certificates" && (r.Method == "GET" || r.Method == "POST"):
		h.manageVPNCertificates(w, r)
	case r.URL.Path == "/api/vpn-mesh-identity" && r.Method == "POST":
		h.generateMeshIdentity(w, r)
	case r.URL.Path == "/api/tunnel-accounts" && (r.Method == "GET" || r.Method == "PUT"):
		h.tunnelAccounts(w, r)
	case r.URL.Path == "/api/client-key" && (r.Method == "GET" || r.Method == "PUT"):
		h.clientKey(w, r)
	case r.URL.Path == "/api/vpn-online" && (r.Method == "GET" || r.Method == "POST"):
		h.vpnOnline(w, r)
	case r.URL.Path == "/api/vpn-diagnose" && r.Method == "POST":
		h.diagnoseVPN(w, r)
	case r.URL.Path == "/api/vpn-bundle" && r.Method == "POST":
		h.vpnBundle(w, r)
	case r.URL.Path == "/api/vpn-profiles" && (r.Method == "GET" || r.Method == "POST"):
		h.vpnProfiles(w, r)
	case r.URL.Path == "/api/vpn-certificate" && r.Method == "POST":
		h.vpnCertificate(w, r)
	case r.URL.Path == "/api/vpn-client-file" && r.Method == "POST":
		h.importVPNClientFile(w, r)
	case r.URL.Path == "/api/vpn-mesh-probe" && r.Method == "POST":
		h.testMeshEndpoints(w, r)
	case r.URL.Path == "/api/vpn-test-certificate" && r.Method == "POST":
		h.generateVPNTestCertificate(w, r)
	case r.URL.Path == "/api/vpn-server-files" && (r.Method == "GET" || r.Method == "PUT"):
		h.vpnServerFiles(w, r)
	case r.URL.Path == "/api/vpn-accounts" && (r.Method == "GET" || r.Method == "PUT"):
		h.vpnAccounts(w, r)
	case r.URL.Path == "/api/stats" && r.Method == "GET":
		reply(w, 200, struct {
			tunnel.TrafficSnapshot
			Health RuntimeHealth `json:"health"`
		}{h.view.Stats.Snapshot(), h.runtimeHealth()})
	case r.URL.Path == "/api/health" && r.Method == "GET":
		health := h.runtimeHealth()
		status := http.StatusOK
		if !health.Healthy {
			status = http.StatusServiceUnavailable
		}
		reply(w, status, health)
	case r.URL.Path == "/api/config" && r.Method == "GET":
		h.getConfig(w)
	case r.URL.Path == "/api/config" && r.Method == "PUT":
		h.putConfig(w, r)
	case r.URL.Path == "/api/vpn-restart" && r.Method == "POST":
		h.restartVPN(w, r)
	case (r.URL.Path == "/api/vpn-start" || r.URL.Path == "/api/vpn-stop") && r.Method == "POST":
		h.controlVPN(w, r)
	case r.URL.Path == "/api/vpn-server-validate" && r.Method == "POST":
		h.validateServerVPN(w, r)
	case r.URL.Path == "/api/vpn-test" && r.Method == "POST":
		h.testVPN(w, r)
	case r.URL.Path == "/api/proxy-test" && r.Method == "POST":
		h.testProxy(w, r)
	case r.URL.Path == "/api/apply" && r.Method == "POST":
		h.applyProxy(w, r)
	case r.URL.Path == "/api/restart-service" && r.Method == "POST":
		h.restartService(w, r)
	case r.URL.Path == "/api/logout" && r.Method == "POST":
		h.logout(w, r)
	case r.URL.Path == "/api/account" && r.Method == "PUT":
		h.changeAccount(w, r, s)
	default:
		problem(w, 405, "请求方法或接口不存在")
	}
}

// Return only health fields; configuration and credentials are never exposed.
func (h *Handler) runtimeHealth() RuntimeHealth {
	if h.view.Health != nil {
		return h.view.Health()
	}
	var result RuntimeHealth
	if h.view.Runtime != nil {
		if v, ok := h.view.Runtime().(map[string]any); ok {
			result.Running, _ = v["running"].(bool)
			if result.Healthy, ok = v["healthy"].(bool); !ok {
				result.Healthy = result.Running
			}
			result.QUIC, result.VPN = v["quic"], v["vpn"]
		}
	}
	return result
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set(
		"Content-Security-Policy",
		("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src " +
			"'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
	)
}

// serveAsset 只暴露明确列出的页面文件，每次从磁盘读取以支持热更新。
func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request) bool {
	if !(r.URL.Path == "/" || r.URL.Path == "/assets/app.css" || r.URL.Path == "/assets/app.js" || r.URL.Path == "/assets/i18n.js") {
		return false
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return true
	}
	name := "index.html"
	typ := "text/html; charset=utf-8"
	if r.URL.Path != "/" {
		name = strings.TrimPrefix(r.URL.Path, "/assets/")
		if name == "app.css" {
			typ = "text/css; charset=utf-8"
		} else {
			typ = "text/javascript; charset=utf-8"
		}
	}
	// Read from disk on every request so interface updates need no rebuild
	// or proxy restart. Only these explicit routes expose files.
	b, e := regularRead(filepath.Join(h.cfg.WebDir, name), 1<<20)
	if e != nil {
		problem(w, 503, "管理界面文件不可读取，请检查 web-dir")
		return true
	}
	w.Header().Set("Content-Type", typ)
	_, _ = w.Write(b)
	return true
}

func (h *Handler) getStatus(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ae := loadAccount(h.cfg.UsersFile)
	s, e := h.readSession(r)
	v := map[string]any{
		"version":                 buildinfo.Version,
		"setup_required":          os.IsNotExist(ae),
		"authenticated":           e == nil,
		"role":                    h.view.Role,
		"session_timeout_seconds": h.cfg.SessionTimeout.Seconds(),
	}
	if os.IsNotExist(ae) {
		path, err := filepath.Abs(h.cfg.SetupTokenFile)
		if err != nil {
			problem(w, 500, "无法解析初始化令牌文件路径")
			return
		}
		v["setup_token_file"] = path
	}
	if e == nil {
		v["username"], v["csrf"], v["expires"] = s.Username, s.CSRF, s.Expires
	}
	reply(w, 200, v)
	return
}

func (h *Handler) applyProxy(w http.ResponseWriter, r *http.Request) {
	// 等待锁期间会话可能已经到期，因此提交前再次验证会话和 CSRF。
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.authorizeMutation(w, r) {
		return
	}
	if h.view.Apply == nil {
		problem(w, 503, "代理重启不可用")
		return
	}
	if e := h.view.Apply(); e != nil {
		current, _ := regularRead(h.view.AppConfigPath, 1<<20)
		var invalid *vpn.ValidationError
		if errors.As(e, &invalid) {
			h.configValidationProblem(w, e, string(current))
		} else {
			problem(w, 409, e.Error())
		}
		return
	}
	h.credentialFilesPending = false
	h.vpnLiveDeferred = nil
	b, e := regularRead(h.view.AppConfigPath, 1<<20)
	if e == nil {
		h.startupRevision = h.restartDigest(b)
		h.startupContent = append([]byte(nil), b...)
	}
	reply(w, 200, map[string]any{"applied": true})
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.authorizeMutation(w, r) {
		return
	}
	if c, e := r.Cookie(h.cookie); e == nil {
		if e = os.Remove(h.sessionPath(c.Value)); e != nil && !os.IsNotExist(e) {
			problem(w, 500, "退出登录失败")
			return
		}
	}
	h.clearCookie(w, r)
	reply(w, 200, map[string]bool{"ok": true})
}

func (h *Handler) restartService(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ExpectedPID int `json:"expected_pid"`
	}
	if !decode(w, r, &request, 256) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.authorizeMutation(w, r) {
		return
	}
	if request.ExpectedPID <= 0 {
		problem(w, 400, "请刷新配置后使用当前进程标识发起重启")
		return
	}
	if h.view.RestartService == nil {
		problem(w, 409, "当前启动方式不支持 acl_master 整服务重启")
		return
	}
	if err := h.view.RestartService(h.cfg.MasterCtl, h.cfg.MasterSocket, request.ExpectedPID); err != nil {
		problem(w, 409, err.Error())
		return
	}
	// 此处只确认命令已启动，前端必须等到 PID 改变且登录恢复才能报告成功。
	reply(w, http.StatusAccepted, map[string]bool{"restart_requested": true})
}

// Call with mu held immediately before a mutation. Reading a request body or
// waiting for another apply can outlive the session checked by ServeHTTP.
func (h *Handler) authorizeMutation(w http.ResponseWriter, r *http.Request) bool {
	s, e := h.readSession(r)
	if e != nil {
		problem(w, 401, "登录已过期，请重新登录")
		return false
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.CSRF)) != 1 {
		problem(w, 403, "请求验证失败，请刷新页面")
		return false
	}
	return true
}
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) {
	if !h.allowAttempt(r) {
		problem(w, 429, "尝试次数过多，请五分钟后再试")
		return
	}
	select {
	case h.authGate <- struct{}{}:
		defer func() { <-h.authGate }()
	default:
		problem(w, 429, "正在处理登录，请稍后重试")
		return
	}
	var input struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if !decode(w, r, &input, 8192) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	a, e := loadAccount(h.cfg.UsersFile)
	if r.URL.Path == "/api/setup" {
		if !os.IsNotExist(e) {
			problem(w, 409, "管理员已创建或账号文件不可读取")
			return
		}
		token, e := regularRead(h.cfg.SetupTokenFile, 256)
		if e != nil ||
			subtle.ConstantTimeCompare([]byte(strings.TrimSpace(string(token))), []byte(input.SetupToken)) != 1 {
			problem(w, 403, "初始化令牌无效")
			return
		}
		a, e = makeAccount(strings.TrimSpace(input.Username), input.Password)
		if e != nil {
			problem(w, 400, e.Error())
			return
		}
		b, _ := json.MarshalIndent(a, "", "  ")
		if e = exclusiveFile(h.cfg.UsersFile, b); e != nil {
			problem(w, 409, "账号创建失败，可能已由另一个请求创建")
			return
		}
		_ = os.Remove(h.cfg.SetupTokenFile)
	} else if e != nil || !a.verify(input.Username, input.Password) {
		problem(w, 401, "用户名或密码不正确")
		return
	}
	if e = h.newSession(w, r, a); e != nil {
		problem(w, 500, "无法保存登录会话："+e.Error())
	}
}
func (h *Handler) clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(
		w,
		&http.Cookie{
			Name:     h.cookie,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   secureRequest(r),
			SameSite: http.SameSiteStrictMode,
		},
	)
}
func (h *Handler) changeAccount(w http.ResponseWriter, r *http.Request, s loginSession) {
	select {
	case h.authGate <- struct{}{}:
		defer func() { <-h.authGate }()
	default:
		problem(w, 429, "正在处理账号请求，请稍后重试")
		return
	}
	var input struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
	}
	if !decode(w, r, &input, 8192) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.authorizeMutation(w, r) {
		return
	}
	a, e := loadAccount(h.cfg.UsersFile)
	if e != nil || !a.verify(s.Username, input.CurrentPassword) {
		problem(w, 403, "当前密码不正确")
		return
	}
	next, e := makeAccount(strings.TrimSpace(input.Username), input.Password)
	if e != nil {
		problem(w, 400, e.Error())
		return
	}
	b, _ := json.MarshalIndent(next, "", "  ")
	if e = atomicFile(h.cfg.UsersFile, b); e != nil {
		problem(w, 500, "账号保存失败")
		return
	}
	// The credential revision invalidates every existing session, including this one.
	files, _ := os.ReadDir(h.cfg.SessionDir)
	for _, f := range files {
		if sessionFile(f.Name()) {
			_ = os.Remove(filepath.Join(h.cfg.SessionDir, f.Name()))
		}
	}
	h.clearCookie(w, r)
	reply(w, 200, map[string]bool{"login_required": true})
}
func secretConfigKey(line string) string {
	key, _, ok := strings.Cut(line, "=")
	if !ok {
		return ""
	}
	key = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(key), "\uFEFF"))
	switch key {
	case "password", "master_args", "master_env":
		return key
	}
	return ""
}
func redactConfig(b []byte) string {
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		key, raw, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(key) == "proxies" {
			value, _, err := fieldValue(raw, true)
			mappings, parseErr := proxyMappings(value)
			if err == nil && parseErr == nil {
				if value == "" {
					continue
				}
				data, _ := json.Marshal(maskedMappings(mappings))
				prefix, _, _ := strings.Cut(line, "=")
				lines[i] = prefix + "= " + strconv.Quote(string(data))
			} else {
				lines[i] = "proxies = " + strconv.Quote(secretMarker)
			}
			continue
		}
		if secretConfigKey(line) != "" {
			key, _, _ := strings.Cut(line, "=")
			lines[i] = key + "= " + strconv.Quote(secretMarker)
		}
	}
	return strings.Join(lines, "\n")
}
func restoreSecret(content string, current []byte) (string, error) {
	saved := make(map[string]string)
	for _, line := range strings.Split(string(current), "\n") {
		if key := secretConfigKey(line); key != "" {
			saved[key] = line
		}
	}
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if key := secretConfigKey(line); key != "" {
			_, value, _ := strings.Cut(line, "=")
			if value = strings.TrimSpace(value); value == strconv.Quote(secretMarker) || value == secretMarker {
				if saved[key] == "" {
					return "", errors.New("没有可保留的密码，请填写代理密码")
				}
				lines[i] = saved[key]
			}
		}
	}
	restored := strings.Join(lines, "\n")
	mappings, _, err := mappingConfig([]byte(restored))
	if err != nil {
		return "", err
	}
	hasMarker := false
	for _, m := range mappings {
		if m.Password != nil && *m.Password == secretMarker {
			hasMarker = true
		}
	}
	if hasMarker {
		previous, _, err := mappingConfig(current)
		if err != nil {
			return "", err
		}
		mappings, err = restoreMappingPasswords(mappings, previous)
		if err != nil {
			return "", err
		}
		raw, err := encodeProxyMappings(mappings)
		if err != nil {
			return "", err
		}
		return updateConfigFields([]byte(restored), map[string]string{"proxies": raw})
	}
	return restored, nil
}
func (h *Handler) getConfig(w http.ResponseWriter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, e := regularRead(h.view.AppConfigPath, 1<<20)
	if e != nil {
		problem(w, 500, "无法读取代理配置")
		return
	}
	fields, e := configFields(redactConfig(b))
	if e != nil {
		problem(w, 500, "无法生成配置表单："+e.Error())
		return
	}
	if h.view.Role == "server" {
		visible := fields[:0]
		for _, field := range fields {
			if field.Key != "admin_listen" {
				visible = append(visible, field)
			}
		}
		fields = visible
	}
	if h.view.Role == "client" {
		fields = slices.DeleteFunc(fields, func(f configField) bool { return f.Key == "server" })
	}
	fields = vpnConfigFields(fields, h.view.Role)
	for i := range fields {
		for _, key := range h.view.LiveFields {
			if key == fields[i].Key && h.view.ApplyLive != nil {
				fields[i].Validation.Live = true
			}
		}
		if fields[i].Key == "master_args" {
			fields[i].Validation.Options = argumentOptions(h.view.Role)
		}
	}
	configRevision := digest(b)
	if h.view.Role == "client" {
		fields = clientCredentialFields(fields)
		mappings, _, snapshotRevision, err := h.mappingSnapshot(b)
		if err != nil {
			problem(w, 500, err.Error())
			return
		}
		configRevision = snapshotRevision
		hasFile, hasMappings := false, false
		for _, field := range fields {
			if field.Key == "proxies-file" {
				hasFile = true
			}
			if field.Key == "proxies" {
				hasMappings = true
			}
		}
		if !hasFile {
			fields = append(fields, configField{Key: "proxies-file", Group: "代理与通道", Validation: ruleForConfig("proxies-file"), Description: "独立 JSON 映射文件；相对路径按客户端配置文件目录解析，留空使用内联 proxies。"})
		}
		if !hasMappings {
			fields = append(fields, configField{Key: "proxies", Group: "代理与通道", Validation: ruleForConfig("proxies")})
		}
		for i := range fields {
			if fields[i].Key == "proxies-file" && slices.Contains(h.view.LiveFields, "proxies-file") && h.view.ApplyLive != nil {
				fields[i].Validation.Live = true
			}
		}
		for i := range fields {
			if fields[i].Key == "proxies" {
				fields[i].Kind = "proxies"
				fields[i].Value = ""
				fields[i].Mappings = maskedMappings(mappings)
				fields[i].Validation.Live = h.view.ApplyLive != nil
			}
		}
	}

	if h.view.Role == "client" && h.vpnOnly(b) {
		fields = slices.DeleteFunc(fields, func(f configField) bool { return f.Key == "proxies" || f.Key == "proxies-file" })
		mappings, _, _, err := h.configuredMappingSnapshot(b)
		field := configField{Key: "proxies", Kind: "proxies", Group: "代理与通道"}
		if err == nil {
			field.Mappings = maskedMappings(mappings)
		} else {
			field.Description = "无法读取已保存的代理映射，请检查映射文件。"
		}
		fields = append(fields, field)
	}
	vpnRestartFields := h.vpnRestartFields(b)
	v := map[string]any{
		"fields":               fields,
		"content":              redactConfig(b),
		"revision":             configRevision,
		"requires_restart":     h.restartDigest(b) != h.startupRevision || h.mappingRestartPending || h.credentialFilesPending || len(h.vpnLiveDeferred) > 0,
		"vpn_restart_pending":  len(vpnRestartFields) != 0,
		"vpn_restart_fields":   vpnRestartFields,
		"path":                 h.view.AppConfigPath,
		"role":                 h.view.Role,
		"vpn_support":          vpn.PlatformSupport(h.view.Role),
		"password_placeholder": secretMarker,
	}
	if h.view.Runtime != nil {
		v["runtime"] = h.view.Runtime()
	}
	reply(w, 200, v)
}
func (h *Handler) putConfig(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Profile  *vpnProfileRef    `json:"profile"`
		Content  string            `json:"content"`
		Fields   map[string]string `json:"fields"`
		Proxies  *[]proxyMapping   `json:"proxies"`
		Revision string            `json:"revision"`
		Apply    bool              `json:"apply"`
	}
	if !decode(w, r, &input, 2<<20) {
		return
	}
	if len(input.Content) > 1<<20 {
		problem(w, 413, "配置文件不能超过 1 MiB")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.authorizeMutation(w, r) {
		return
	}
	if _, exists := input.Fields["server"]; h.view.Role == "client" && exists {
		problem(w, 400, "独立 server 配置项已移除，请在端口映射中设置远程服务端地址")
		return
	}
	if _, exists := input.Fields["admin_listen"]; h.view.Role == "server" && exists {
		problem(w, 400, "服务端管理与代理共用监听端口，请修改 master_service")
		return
	}
	current, e := regularRead(h.view.AppConfigPath, 1<<20)
	if e != nil {
		problem(w, 500, "无法读取代理配置")
		return
	}
	if input.Revision == "" || input.Revision != h.configRevision(current) {
		problem(w, 409, "配置已被其他操作修改，请重新加载后再编辑")
		return
	}
	var profiles *vpnProfileStore
	var profileFields map[string]string
	if input.Profile != nil {
		if !input.Apply || input.Content != "" || input.Proxies != nil || !vpnOnlyEdits(input.Fields) && len(input.Fields) > 0 {
			problem(w, 400, "无效的服务器操作")
			return
		}
		profileFields, profiles, e = h.resolveVPNProfile(current, input.Profile, input.Fields)
		if e != nil {
			problem(w, 409, e.Error())
			return
		}
		if input.Fields == nil {
			input.Fields = map[string]string{}
		}
		for key, value := range profileFields {
			input.Fields[key] = value
		}
	}
	if h.view.Role == "client" && h.vpnOnly(current) {
		_, fileEdit := input.Fields["proxies-file"]
		_, inlineEdit := input.Fields["proxies"]
		if input.Proxies != nil || fileEdit || inlineEdit {
			problem(w, 400, "仅 VPN 模式不编辑代理映射；请先切换代理模式或通过完整配置文件设置")
			return
		}
	}
	if h.view.Role == "client" && input.Proxies == nil {
		if path, changed := input.Fields["proxies-file"]; changed {
			mappings, _, err := h.savedMappings(current)
			if err != nil {
				problem(w, 400, err.Error())
				return
			}
			if path != "" {
				raw, readErr := regularRead(proxyconfig.Path(h.view.AppConfigPath, path), proxyconfig.MaxBytes)
				if readErr == nil {
					mappings, err = proxyMappings(string(raw))
				} else if !os.IsNotExist(readErr) {
					err = errors.New("无法读取映射文件，请检查路径和权限")
				}
				if err != nil {
					problem(w, 400, err.Error())
					return
				}
			}
			input.Proxies = &mappings
		}
	}
	independentVPN := !input.Apply && input.Proxies == nil && vpnOnlyEdits(input.Fields)
	meshActivation := false
	if value, ok := input.Fields["vpn-mesh-enabled"]; ok {
		meshActivation, _ = strconv.ParseBool(value)
	}
	if err := validateVPNDraft(input.Fields, h.view.Role); err != nil {
		h.configValidationProblem(w, err, string(current))
		return
	}
	var mappingSave *mappingFileSave
	defer func() { mappingSave.cleanup() }()
	if input.Fields != nil || input.Proxies != nil {
		if input.Content != "" {
			problem(w, 400, "不能同时提交表单和文件内容")
			return
		}
		editable, vpnErr := prepareVPNConfigEdits(current, input.Fields, h.view.Role)
		if vpnErr != nil {
			problem(w, 400, vpnErr.Error())
			return
		}
		if h.view.Role == "client" {
			editable, e = prepareClientConfigEdits(editable, input.Fields)
			if e != nil {
				problem(w, 400, e.Error())
				return
			}
		}
		if input.Proxies != nil {
			if h.view.Role != "client" {
				problem(w, 400, "只有客户端支持代理映射")
				return
			}
			input.Content, mappingSave, e = h.prepareMappingFile(editable, input.Fields, *input.Proxies)
		} else {
			input.Content, e = updateConfigFields(editable, input.Fields)
		}
		if e != nil {
			problem(w, 400, e.Error())
			return
		}
	}
	content, e := restoreSecret(input.Content, current)
	if e != nil {
		problem(w, 400, e.Error())
		return
	}
	f, e := os.CreateTemp(filepath.Dir(h.view.AppConfigPath), ".sgate-validate-*")
	if e != nil {
		problem(w, 500, "无法准备配置校验")
		return
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.WriteString(content); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		problem(w, 500, "无法写入待校验配置")
		return
	}
	var synced map[string]string
	if input.Proxies != nil {
		if mappingSave != nil && h.view.MappingCandidate != nil {
			var addresses []string
			addresses, e = h.view.MappingCandidate(name, mappingSave.path, mappingSave.staged)
			if e == nil {
				content, synced, e = h.syncMappingListeners(name, content, input.Fields, *input.Proxies, addresses)
			}
		} else {
			content, synced, e = h.syncMappingListeners(name, content, input.Fields, *input.Proxies)
		}
		if e != nil {
			problem(w, 400, e.Error())
			return
		}
		if len(synced) > 0 {
			if e = atomicFile(name, []byte(content)); e != nil {
				problem(w, 500, "无法写入待校验配置")
				return
			}
		}
	}
	if meshActivation && h.view.ValidateVPNMesh != nil {
		if e = h.view.ValidateVPNMesh(name); e != nil {
			h.configValidationProblem(w, e, content)
			return
		}
	}
	if mappingSave != nil && h.view.MappingCandidate != nil {
		_, e = h.view.MappingCandidate(name, mappingSave.path, mappingSave.staged)
	} else if !independentVPN || (meshActivation && h.view.ValidateVPNMesh == nil) {
		e = h.view.Validate(name)
	}
	if e != nil {
		h.configValidationProblem(w, e, content)
		return
	}
	// A validator may perform slow certificate/key reads. Detect external edits
	// made during that work before committing the candidate.
	latest, readErr := regularRead(h.view.AppConfigPath, 1<<20)
	if readErr != nil || h.configRevision(latest) != input.Revision {
		problem(w, 409, "校验期间配置发生变化，请重新加载后再编辑")
		return
	}
	if mappingSave != nil {
		content, e = updateConfigFields([]byte(content), map[string]string{"proxies-file": mappingSave.configured})
		if e != nil {
			problem(w, 400, e.Error())
			return
		}
	}
	if profiles != nil {
		// Preserve the previous (possibly unlisted) server before changing the config.
		if err := profiles.save(); err != nil {
			problem(w, 500, "无法保存 VPN 服务器列表")
			return
		}
		synced = profileFields
	}
	h.commitConfigWithVPNDraft(w, current, content, input.Apply, synced, independentVPN, mappingSave)
}

// commitConfig 在 h.mu 持有期间执行：先备份并保存，应用失败则恢复原文件。
func (h *Handler) commitConfig(
	w http.ResponseWriter,
	current []byte,
	content string,
	apply bool,
	synced map[string]string,
	mappings ...*mappingFileSave,
) {
	h.commitConfigWithVPNDraft(w, current, content, apply, synced, false, mappings...)
}

func (h *Handler) commitConfigWithVPNDraft(
	w http.ResponseWriter,
	current []byte,
	content string,
	apply bool,
	synced map[string]string,
	independentVPN bool,
	mappings ...*mappingFileSave,
) {
	var mappingSave *mappingFileSave
	if len(mappings) > 0 {
		mappingSave = mappings[0]
	}
	fail := func(status int, message string) {
		if rollbackErr := mappingSave.rollback(); rollbackErr != nil {
			message += "；映射文件回滚失败，请检查备份"
		}
		problem(w, status, message)
	}
	if e := mappingSave.write(); e != nil {
		problem(w, 409, e.Error())
		return
	}
	var e error
	if e = atomicFile(h.view.AppConfigPath+".bak", current); e != nil {
		fail(500, "无法保存配置备份")
		return
	}
	if e = atomicFile(h.view.AppConfigPath, []byte(content)); e != nil {
		fail(500, "配置保存失败")
		return
	}
	live := h.changedLiveFields(current, content)
	if mappingSave != nil && h.view.ApplyLive != nil && !slices.Contains(live, "proxies") {
		live = append(live, "proxies")
	}
	requiresRestart := h.restartDigest([]byte(content)) != h.startupRevision || h.mappingRestartPending || h.credentialFilesPending || len(h.vpnLiveDeferred) > 0
	// 有非热参数待应用时保持原重启流程，否则不触碰现有隧道和业务连接。
	mappingLive := slices.Contains(live, "proxies-file") || slices.Contains(live, "proxies") || slices.Contains(live, "master_service")
	restart := apply && (h.view.ApplyLive == nil || requiresRestart || len(live) == 0)
	if restart {
		if h.view.Apply == nil {
			e = errors.New("代理重启不可用")
		} else {
			e = h.view.Apply()
		}
	} else if len(live) > 0 {
		e = h.view.ApplyLive(live)
	}
	var deferred []string
	if !restart && len(live) > 0 {
		if e != nil && independentVPN {
			deferred = append([]string(nil), live...)
			for _, key := range deferred {
				if !slices.Contains(h.vpnLiveDeferred, key) {
					h.vpnLiveDeferred = append(h.vpnLiveDeferred, key)
				}
			}
			live = nil
			requiresRestart = true
			e = nil
		} else if e == nil {
			h.vpnLiveDeferred = slices.DeleteFunc(h.vpnLiveDeferred, func(key string) bool { return slices.Contains(live, key) })
		}
	}
	requiresRestart = h.restartDigest([]byte(content)) != h.startupRevision || h.mappingRestartPending || h.credentialFilesPending || len(h.vpnLiveDeferred) > 0
	serviceRestart := errors.Is(e, ErrMappingServiceRestart)
	if serviceRestart {
		e = nil
		live = nil
		requiresRestart = true
	}
	if e != nil {
		if restoreErr := atomicFile(h.view.AppConfigPath, current); restoreErr != nil {
			fail(500, "应用失败，且无法恢复配置文件："+e.Error())
			return
		}
		var invalid *vpn.ValidationError
		if errors.As(e, &invalid) {
			if rollbackErr := mappingSave.rollback(); rollbackErr != nil {
				problem(w, 500, "应用失败，映射文件回滚失败，请检查备份")
			} else {
				h.configValidationProblem(w, e, content)
			}
		} else {
			fail(409, e.Error())
		}
		return
	}
	if mappingLive {
		h.mappingRestartPending = serviceRestart
		requiresRestart = h.restartDigest([]byte(content)) != h.startupRevision || h.mappingRestartPending || h.credentialFilesPending || len(h.vpnLiveDeferred) > 0
	}
	if restart {
		h.credentialFilesPending = false
		h.vpnLiveDeferred = nil
		h.startupRevision = h.restartDigest([]byte(content))
		h.startupContent = []byte(content)
		h.vpnAccountRestartPending = false
		h.vpnRestartAttemptFields = nil
		requiresRestart = false
	}
	vpnRestartFields := h.vpnRestartFields([]byte(content))
	result := map[string]any{
		"revision": h.configRevision([]byte(content)), "requires_restart": requiresRestart,
		"vpn_restart_pending": len(vpnRestartFields) != 0, "vpn_restart_fields": vpnRestartFields,
		"applied": restart, "live_applied": live, "service_restart_required": serviceRestart,
	}
	if len(deferred) > 0 {
		result["live_deferred"] = deferred
	}
	if len(synced) > 0 {
		result["synced_fields"] = synced
	}
	if h.view.Role == "client" && (mappingSave != nil || mappingLive) {
		if mappings, _, err := h.savedMappings([]byte(content)); err == nil {
			result["proxy_mappings"] = maskedMappings(mappings)
		}
	}
	if h.view.Runtime != nil {
		result["runtime"] = h.view.Runtime()
	}
	reply(w, 200, result)
}

func exclusiveFile(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".sgate-account-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = configfile.ProtectFile(f); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	// Linking the complete file is atomic and cannot overwrite a concurrent setup.
	if e = os.Link(f.Name(), path); e != nil {
		return e
	}
	return configfile.SyncDirectory(filepath.Dir(path))
}
