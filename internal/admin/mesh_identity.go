package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type meshIdentityInput struct {
	NodeID     string `json:"node_id"`
	Mode       string `json:"mode"`
	Revision   string `json:"revision"`
	PreserveCA bool   `json:"preserve_ca"`
	CAPath     string `json:"ca_path"`
}
type meshIdentityResult struct {
	NodeID    string                   `json:"node_id"`
	Mode      string                   `json:"mode"`
	Files     map[string]vpnServerFile `json:"files"`
	CSR       string                   `json:"csr_pem,omitempty"`
	CAPEM     string                   `json:"ca_pem,omitempty"`
	CAKeyPath string                   `json:"ca_key_path,omitempty"`
	Expires   string                   `json:"expires,omitempty"`
}

var meshIdentityID = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)

func (h *Handler) generateMeshIdentity(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "server" {
		problem(w, 404, "仅服务端支持本机生成组网证书")
		return
	}
	var input meshIdentityInput
	if !decode(w, r, &input, 8192) {
		return
	}
	if len(input.NodeID) > 253 || !meshIdentityID.MatchString(input.NodeID) || (input.Mode != "new-ca" && input.Mode != "csr" && input.Mode != "existing-ca") {
		problem(w, 400, "请填写有效节点 ID 并选择证书生成方式")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.readSession(r); err != nil {
		problem(w, 401, "登录已过期，请重新登录")
		return
	}
	current, err := regularRead(h.view.AppConfigPath, 1<<20)
	if err != nil {
		problem(w, 400, "无法读取服务配置")
		return
	}
	if input.Revision == "" || input.Revision != h.configRevision(current) {
		problem(w, 409, "配置已变化，请重新加载后再生成证书")
		return
	}
	var trust []byte
	if input.Mode == "new-ca" && input.PreserveCA && input.CAPath != "" {
		path := input.CAPath
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(h.view.AppConfigPath), path)
		}
		trust, err = regularRead(path, maxVPNServerFile)
		if err != nil {
			problem(w, 400, "无法读取需保留的 CA 公钥文件")
			return
		}
		if _, message := validateVPNServerFile("vpn-mesh-ca", string(trust)); message != "" {
			problem(w, 400, message)
			return
		}
	}
	base := filepath.Dir(h.view.AppConfigPath)
	var result meshIdentityResult
	if input.Mode == "existing-ca" {
		ca, caErr := regularRead(filepath.Join(base, "mesh-authority", "ca.pem"), maxVPNServerFile)
		key, keyErr := regularRead(filepath.Join(base, "mesh-authority", "ca.key"), maxVPNServerFile)
		defer clear(key)
		if caErr != nil || keyErr != nil {
			problem(w, 400, "统一 CA 不可用，请安装专用 CA 包或使用 CSR 外部签发")
			return
		}
		result, err = issueMeshIdentity(base, input.NodeID, ca, key, time.Now())
	} else {
		result, err = createMeshIdentity(base, input.NodeID, input.Mode, trust, time.Now())
	}
	if err != nil {
		problem(w, 500, "无法在本机生成组网证书，请检查配置目录权限及磁盘空间")
		return
	}
	if h.vpnDraftFiles == nil {
		h.vpnDraftFiles = make(map[string]string)
	}
	for field, file := range result.Files {
		if file.Path != "" {
			h.vpnDraftFiles[file.Path] = field
		}
	}
	// Log identity and mode only, never PEM content or private material.
	log.Printf("admin_audit mesh_identity_generated node_id=%q mode=%q", input.NodeID, input.Mode)
	reply(w, 200, result)
}

// Every generation has a private directory. Existing identities and CA files
// are never overwritten; failed generations leave no partial credentials.
func createMeshIdentity(base, id, mode string, trust []byte, now time.Time) (result meshIdentityResult, err error) {
	result = meshIdentityResult{NodeID: id, Mode: mode, Files: map[string]vpnServerFile{}}
	if len(id) > 253 || !meshIdentityID.MatchString(id) || (mode != "new-ca" && mode != "csr") {
		return result, errors.New("invalid mesh identity request")
	}
	if mode == "new-ca" && len(trust) > 0 {
		if _, message := validateVPNServerFile("vpn-mesh-ca", string(trust)); message != "" {
			return result, errors.New(message)
		}
	}
	base, err = filepath.Abs(base)
	if err != nil {
		return result, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return result, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return result, err
	}
	defer clear(private)
	dir, err := os.MkdirTemp(base, "mesh-identity-")
	if err != nil {
		return result, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	write := func(name string, data []byte) (string, error) {
		path := filepath.Join(dir, name)
		if e := exclusiveFile(path, data); e != nil {
			return "", e
		}
		return path, nil
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(keyPEM)
	path, err := write("node.key", keyPEM)
	if err != nil {
		return result, err
	}
	result.Files["vpn-mesh-key"] = vpnServerFile{Path: path, Revision: vpnServerFileRevision(path)}
	if mode == "csr" {
		der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id}, DNSNames: []string{id}}, key)
		if e != nil {
			return result, e
		}
		result.CSR = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		if _, err = write("node.csr", []byte(result.CSR)); err != nil {
			return result, err
		}
		// Reserve a new, absent certificate path so later signed-certificate
		// uploads target this draft rather than the configured old identity.
		result.Files["vpn-mesh-cert"] = vpnServerFile{Path: filepath.Join(dir, "node.pem")}
		return result, nil
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return result, err
	}
	serial := func() (*big.Int, error) {
		n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e == nil {
			n.Add(n, big.NewInt(1))
		}
		return n, e
	}
	caSerial, err := serial()
	if err != nil {
		return result, err
	}
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "sgate mesh CA " + id}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return result, err
	}
	caPrivate, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return result, err
	}
	defer clear(caPrivate)
	caPrivatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caPrivate})
	defer clear(caPrivatePEM)
	result.CAKeyPath, err = write("ca.key", caPrivatePEM)
	if err != nil {
		return result, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	result.CAPEM = strings.TrimSpace(string(trust))
	if result.CAPEM != "" {
		result.CAPEM += "\n"
	}
	result.CAPEM += string(caPEM)
	if len(result.CAPEM) > maxVPNServerFile {
		return result, errors.New("CA trust bundle too large")
	}
	path, err = write("ca.pem", []byte(result.CAPEM))
	if err != nil {
		return result, err
	}
	result.Files["vpn-mesh-ca"] = vpnServerFile{Path: path, Revision: vpnServerFileRevision(path)}
	leafSerial, err := serial()
	if err != nil {
		return result, err
	}
	leaf := &x509.Certificate{SerialNumber: leafSerial, Subject: pkix.Name{CommonName: id}, DNSNames: []string{id}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return result, err
	}
	path, err = write("node.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		return result, err
	}
	result.Files["vpn-mesh-cert"] = vpnServerFile{Path: path, Revision: vpnServerFileRevision(path)}
	result.Expires = leaf.NotAfter.UTC().Format(time.RFC3339)
	return result, nil
}
