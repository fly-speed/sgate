package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

var vpnDNSLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

// Accept a host, never an endpoint URL, wildcard or listener address.
func setVPNServerSAN(cert *x509.Certificate, host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return false
		}
		cert.IPAddresses = []net.IP{addr.AsSlice()}
		return true
	}
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !vpnDNSLabel.MatchString(label) {
			return false
		}
	}
	cert.DNSNames = []string{host}
	return true
}

func (h *Handler) generateVPNTestCertificate(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "server" {
		problem(w, 404, "服务端 VPN 文件管理不可用")
		return
	}
	var in struct{ Host, Expires, Revision string }
	if !decode(w, r, &in, 4096) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.authorizeMutation(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	current, err := regularRead(h.view.AppConfigPath, 1<<20)
	if err != nil || in.Revision == "" || in.Revision != h.configRevision(current) {
		problem(w, 409, "配置已变化，请重新加载后再生成证书")
		return
	}
	if h.profileOverridden(map[string]string{"vpn-tls-cert": "", "vpn-tls-key": ""}) {
		problem(w, 409, "命令行已指定 VPN 证书或私钥，无法自动填入")
		return
	}
	now := time.Now().UTC()
	expiry, err := time.Parse(time.RFC3339, in.Expires)
	expiry = expiry.UTC().Truncate(time.Second)
	if err != nil || !expiry.After(now) || expiry.Year() > 9999 {
		problem(w, 400, "请选择晚于当前时间的证书过期时间")
		return
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	cert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "sgate VPN test server"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: expiry,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if !setVPNServerSAN(cert, host) {
		problem(w, 400, "请填写有效的 IP 或域名，不含协议、端口或路径")
		return
	}
	files, err := h.saveVPNTestCertificate(cert)
	if err != nil {
		problem(w, 500, "无法生成 VPN 测试证书，请检查配置目录权限及磁盘空间")
		return
	}
	if h.vpnDraftFiles == nil {
		h.vpnDraftFiles = make(map[string]string)
	}
	for field, file := range files {
		h.vpnDraftFiles[file.Path] = field
	}
	log.Printf("admin_audit vpn_test_certificate_generated host=%q expires=%s", host, expiry.Format(time.RFC3339))
	reply(w, 200, map[string]any{"files": files, "expires": expiry, "host": host})
}

// Use separate, protected files, even when the wizard is displaying the proxy's TLS pair.
func (h *Handler) saveVPNTestCertificate(cert *x509.Certificate) (map[string]vpnServerFile, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	defer clear(secret)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path, err := h.createVPNServerFile("vpn-tls-cert", public)
	if err != nil {
		return nil, err
	}
	keyPath, err := h.createVPNServerFile("vpn-tls-key", secret)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return map[string]vpnServerFile{
		"vpn-tls-cert": {Path: path, Revision: vpnServerFileRevision(path)},
		"vpn-tls-key":  {Path: keyPath, Revision: vpnServerFileRevision(keyPath)},
	}, nil
}
