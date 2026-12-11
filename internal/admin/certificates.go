package admin

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const certificateArchiveLimit = 1 << 20
const certificateRecordLimit = 128

var certificateRecordID = regexp.MustCompile(`^(ca-|mesh-identity-)[0-9]+$`)

type certificateRecord struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	NodeID      string `json:"node_id,omitempty"`
	IssuerID    string `json:"issuer_id,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	Created     string `json:"created"`
	Expires     string `json:"expires"`
	Fingerprint string `json:"fingerprint"`
	CanSign     bool   `json:"can_sign,omitempty"`
}
type certificateInput struct {
	Action   string `json:"action"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	NodeID   string `json:"node_id"`
	Archive  string `json:"archive"`
	Revision string `json:"revision"`
}
type nodeCertificateManifest struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	NodeID  string `json:"node_id"`
}

func certificateMetadata(id, kind string, cert *x509.Certificate) certificateRecord {
	sum := sha256.Sum256(cert.Raw)
	fingerprint := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, 32)
	for i := 0; i < len(fingerprint); i += 2 {
		parts = append(parts, fingerprint[i:i+2])
	}
	return certificateRecord{ID: id, Kind: kind, Name: cert.Subject.CommonName, Created: cert.NotBefore.UTC().Format(time.RFC3339), Expires: cert.NotAfter.UTC().Format(time.RFC3339), Fingerprint: strings.Join(parts, ":")}
}
func certificateStore(base string, create bool) (string, error) {
	root := filepath.Join(base, "mesh-certificates")
	info, err := os.Lstat(root)
	if os.IsNotExist(err) && create {
		err = os.Mkdir(root, 0700)
		if err != nil {
			return "", err
		}
		info, err = os.Lstat(root)
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("invalid certificate directory")
	}
	return root, nil
}
func installedCertificateAuthority(base string) (certificateRecord, error) {
	var result certificateRecord
	public, err := regularRead(filepath.Join(base, "mesh-authority", "ca.pem"), maxVPNServerFile)
	if err != nil {
		return result, err
	}
	if _, message := validateVPNServerFile("vpn-mesh-ca", string(public)); message != "" {
		return result, errors.New(message)
	}
	block, _ := pem.Decode(public)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return result, err
	}
	result = certificateMetadata("installed", "ca", cert)
	// Listing metadata never reads a private key.
	info, err := os.Lstat(filepath.Join(base, "mesh-authority", "ca.key"))
	result.CanSign = err == nil && info.Mode().IsRegular()
	return result, nil
}
func loadCertificateRecord(base, id string) (certificateRecord, string, error) {
	var record certificateRecord
	if id == "installed" {
		v, err := installedCertificateAuthority(base)
		return v, filepath.Join(base, "mesh-authority"), err
	}
	if !certificateRecordID.MatchString(id) {
		return record, "", errors.New("invalid certificate ID")
	}
	root, err := certificateStore(base, false)
	if err != nil {
		return record, "", err
	}
	dir := filepath.Join(root, id)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return record, "", errors.New("invalid certificate directory")
	}
	raw, err := regularRead(filepath.Join(dir, "record.json"), 8192)
	if err != nil {
		return record, "", err
	}
	if err = json.Unmarshal(raw, &record); err != nil || record.ID != id || (record.Kind != "ca" && record.Kind != "node") {
		return certificateRecord{}, "", errors.New("invalid certificate record")
	}
	if record.Kind == "ca" {
		info, e := os.Lstat(filepath.Join(dir, "ca.key"))
		record.CanSign = e == nil && info.Mode().IsRegular()
	}
	return record, dir, nil
}
func listCertificateRecords(base string) ([]certificateRecord, error) {
	records := make([]certificateRecord, 0)
	if v, err := installedCertificateAuthority(base); err == nil {
		records = append(records, v)
	}
	root, err := certificateStore(base, false)
	if os.IsNotExist(err) {
		return records, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !certificateRecordID.MatchString(entry.Name()) {
			continue
		}
		if v, _, e := loadCertificateRecord(base, entry.Name()); e == nil {
			records = append(records, v)
		}
		if len(records) > certificateRecordLimit+1 {
			return nil, errors.New("too many certificate records")
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].ID == "installed" || records[j].ID == "installed" {
			return records[i].ID == "installed" && records[j].ID != "installed"
		}
		return records[i].Created > records[j].Created
	})
	return records, nil
}
func saveCertificateRecord(dir string, record certificateRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return exclusiveFile(filepath.Join(dir, "record.json"), data)
}
func createCertificateAuthority(root, name string, now time.Time) (record certificateRecord, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return record, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return record, err
	}
	serial.Add(serial, big.NewInt(1))
	ca := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		return record, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return record, err
	}
	defer clear(private)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(keyPEM)
	dir, err := os.MkdirTemp(root, "ca-")
	if err != nil {
		return record, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	if err = exclusiveFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return record, err
	}
	if err = exclusiveFile(filepath.Join(dir, "ca.key"), keyPEM); err != nil {
		return record, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return record, err
	}
	record = certificateMetadata(filepath.Base(dir), "ca", cert)
	record.CanSign = true
	err = saveCertificateRecord(dir, record)
	return record, err
}

func validateNodeCertificateBundle(caPEM, certPEM, keyPEM []byte, id string, now time.Time) (*x509.Certificate, error) {
	if len(id) > 253 || !meshIdentityID.MatchString(id) {
		return nil, errors.New("invalid node ID")
	}
	if _, message := validateVPNServerFile("vpn-mesh-ca", string(caPEM)); message != "" {
		return nil, errors.New(message)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if cert.IsCA || len(cert.DNSNames) != 1 || cert.DNSNames[0] != id {
		return nil, errors.New("node certificate identity mismatch")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, e
		}
		intermediates.AddCert(c)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: id, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return nil, err
		}
	}
	return cert, nil
}

// A node archive accepts exactly these files; CA signing keys never belong in it.
func readNodeCertificateArchive(data []byte, now time.Time) (files map[string][]byte, manifest nodeCertificateManifest, cert *x509.Certificate, err error) {
	files = map[string][]byte{}
	defer func() {
		if err != nil {
			for _, value := range files {
				clear(value)
			}
		}
	}()
	if len(data) > certificateArchiveLimit {
		return files, manifest, nil, errors.New("archive too large")
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return files, manifest, nil, err
	}
	if len(archive.File) != 4 {
		return files, manifest, nil, errors.New("unexpected archive contents")
	}
	total := 0
	for _, entry := range archive.File {
		if entry.Name != "ca.pem" && entry.Name != "node.pem" && entry.Name != "node.key" && entry.Name != "manifest.json" {
			return files, manifest, nil, errors.New("unexpected archive filename")
		}
		if _, exists := files[entry.Name]; exists || !entry.Mode().IsRegular() || entry.UncompressedSize64 > maxVPNServerFile {
			return files, manifest, nil, errors.New("invalid archive entry")
		}
		reader, e := entry.Open()
		if e != nil {
			return files, manifest, nil, e
		}
		raw, e := io.ReadAll(io.LimitReader(reader, maxVPNServerFile+1))
		reader.Close()
		if e != nil || len(raw) > maxVPNServerFile {
			clear(raw)
			return files, manifest, nil, errors.New("invalid archive size")
		}
		total += len(raw)
		if total > certificateArchiveLimit {
			clear(raw)
			return files, manifest, nil, errors.New("archive too large")
		}
		files[entry.Name] = raw
	}
	if len(files["manifest.json"]) > 8192 {
		return files, manifest, nil, errors.New("invalid archive manifest")
	}
	if err = json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		return files, manifest, nil, err
	}
	if manifest.Version != 1 || manifest.Kind != "sgate-mesh-node" {
		return files, manifest, nil, errors.New("unsupported node archive")
	}
	cert, err = validateNodeCertificateBundle(files["ca.pem"], files["node.pem"], files["node.key"], manifest.NodeID, now)
	return files, manifest, cert, err
}
func writeCertificateArchive(files map[string][]byte) ([]byte, error) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0600)
		writer, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err = writer.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func (h *Handler) manageVPNCertificates(w http.ResponseWriter, r *http.Request) {
	if h.view.Role != "server" {
		problem(w, 404, "证书管理仅服务端可用")
		return
	}
	var input certificateInput
	if r.Method == http.MethodPost && !decode(w, r, &input, 2*certificateArchiveLimit) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	session, err := h.readSession(r)
	if err != nil {
		problem(w, 401, "登录已过期，请重新登录")
		return
	}
	base, err := filepath.Abs(filepath.Dir(h.view.AppConfigPath))
	if err != nil {
		problem(w, 500, "无法读取证书管理目录")
		return
	}
	if r.Method == http.MethodGet {
		records, e := listCertificateRecords(base)
		if e != nil {
			problem(w, 500, "无法读取证书管理目录")
			return
		}
		reply(w, 200, map[string]any{"records": records})
		return
	}
	audit := func(record certificateRecord) {
		log.Printf("admin_audit certificate_manager action=%q actor=%q id=%q node_id=%q", input.Action, session.Username, record.ID, record.NodeID)
	}
	if input.Action == "create-ca" || input.Action == "issue-node" || input.Action == "import-node" {
		records, e := listCertificateRecords(base)
		if e != nil {
			problem(w, 500, "无法读取证书管理目录")
			return
		}
		if len(records) >= certificateRecordLimit {
			problem(w, 409, "证书记录数量已达上限")
			return
		}
		root, e := certificateStore(base, true)
		if e != nil {
			problem(w, 500, "无法创建证书管理目录")
			return
		}
		var record certificateRecord
		switch input.Action {
		case "create-ca":
			name := strings.TrimSpace(input.Name)
			if name == "" || len([]rune(name)) > 80 || strings.ContainsAny(name, "\x00\r\n") {
				problem(w, 400, "请输入 1～80 字符的 CA 名称")
				return
			}
			record, err = createCertificateAuthority(root, name, time.Now())
		case "issue-node":
			if len(input.NodeID) > 253 || !meshIdentityID.MatchString(input.NodeID) {
				problem(w, 400, "请先填写有效的组网节点 ID。")
				return
			}
			ca, dir, e := loadCertificateRecord(base, input.ID)
			if e != nil || ca.Kind != "ca" || !ca.CanSign {
				problem(w, 400, "请选择可签发的 CA")
				return
			}
			public, e := regularRead(filepath.Join(dir, "ca.pem"), maxVPNServerFile)
			if e != nil {
				problem(w, 400, "CA 证书或签名私钥不可读取")
				return
			}
			private, e := regularRead(filepath.Join(dir, "ca.key"), maxVPNServerFile)
			if e != nil {
				problem(w, 400, "CA 证书或签名私钥不可读取")
				return
			}
			defer clear(private)
			result, e := issueMeshIdentity(root, input.NodeID, public, private, time.Now())
			if e != nil {
				problem(w, 400, "CA 已过期、用途无效或公私钥不匹配")
				return
			}
			dir = filepath.Dir(result.Files["vpn-mesh-cert"].Path)
			leafPEM, e := regularRead(filepath.Join(dir, "node.pem"), maxVPNServerFile)
			if e == nil {
				block, _ := pem.Decode(leafPEM)
				var leaf *x509.Certificate
				leaf, e = x509.ParseCertificate(block.Bytes)
				if e == nil {
					record = certificateMetadata(filepath.Base(dir), "node", leaf)
					record.NodeID = input.NodeID
					record.IssuerID = ca.ID
					record.Issuer = ca.Name
					e = saveCertificateRecord(dir, record)
				}
			}
			err = e
			if err != nil {
				os.RemoveAll(dir)
			}
		case "import-node":
			raw, e := base64.StdEncoding.DecodeString(input.Archive)
			input.Archive = ""
			if e != nil {
				problem(w, 400, "无效的节点证书包")
				return
			}
			defer clear(raw)
			files, manifest, leaf, e := readNodeCertificateArchive(raw, time.Now())
			if e != nil {
				problem(w, 400, "证书包无效：请检查文件内容、节点身份、有效期和公私钥配对")
				return
			}
			defer func() {
				for _, value := range files {
					clear(value)
				}
			}()
			dir, e := os.MkdirTemp(root, "mesh-identity-")
			if e != nil {
				problem(w, 500, "无法创建证书管理目录")
				return
			}
			for _, name := range []string{"ca.pem", "node.pem", "node.key"} {
				if e = exclusiveFile(filepath.Join(dir, name), files[name]); e != nil {
					break
				}
			}
			if e == nil {
				record = certificateMetadata(filepath.Base(dir), "node", leaf)
				record.NodeID = manifest.NodeID
				record.Issuer = leaf.Issuer.CommonName
				e = saveCertificateRecord(dir, record)
			}
			err = e
			if err != nil {
				os.RemoveAll(dir)
			}
		}
		if err != nil {
			problem(w, 500, "生成或保存证书失败，请检查目录权限及磁盘空间")
			return
		}
		audit(record)
		reply(w, 200, record)
		return
	}
	record, dir, e := loadCertificateRecord(base, input.ID)
	if e != nil {
		problem(w, 404, "证书记录不存在")
		return
	}
	switch input.Action {
	case "use-node":
		if record.Kind != "node" {
			problem(w, 400, "请选择节点证书")
			return
		}
		current, e := regularRead(h.view.AppConfigPath, 1<<20)
		if e != nil || input.Revision == "" || input.Revision != h.configRevision(current) {
			problem(w, 409, "配置已变化，请重新加载后再导入证书草稿")
			return
		}
		result := meshIdentityResult{NodeID: record.NodeID, Files: map[string]vpnServerFile{}}
		ca, e1 := regularRead(filepath.Join(dir, "ca.pem"), maxVPNServerFile)
		cert, e2 := regularRead(filepath.Join(dir, "node.pem"), maxVPNServerFile)
		key, e3 := regularRead(filepath.Join(dir, "node.key"), maxVPNServerFile)
		defer clear(key)
		if e1 != nil || e2 != nil || e3 != nil {
			problem(w, 400, "节点证书文件不可读取")
			return
		}
		if _, err = validateNodeCertificateBundle(ca, cert, key, record.NodeID, time.Now()); err != nil {
			problem(w, 400, "节点证书已过期或文件不匹配")
			return
		}
		if h.vpnDraftFiles == nil {
			h.vpnDraftFiles = map[string]string{}
		}
		for field, name := range map[string]string{"vpn-mesh-ca": "ca.pem", "vpn-mesh-cert": "node.pem", "vpn-mesh-key": "node.key"} {
			path := filepath.Join(dir, name)
			result.Files[field] = vpnServerFile{Path: path, Revision: vpnServerFileRevision(path)}
			h.vpnDraftFiles[path] = field
		}
		audit(record)
		reply(w, 200, result)
	case "export-node", "export-ca":
		if (input.Action == "export-node" && record.Kind != "node") || (input.Action == "export-ca" && (record.Kind != "ca" || !record.CanSign)) {
			problem(w, 400, "证书类型不匹配或缺少签名私钥")
			return
		}
		names := []string{"ca.pem", "node.pem", "node.key"}
		if input.Action == "export-ca" {
			names = []string{"ca.pem", "ca.key"}
		}
		files := map[string][]byte{}
		defer func() {
			for _, value := range files {
				clear(value)
			}
		}()
		for _, name := range names {
			raw, e := regularRead(filepath.Join(dir, name), maxVPNServerFile)
			if e != nil {
				problem(w, 400, "证书文件不可读取")
				return
			}
			files[name] = raw
		}
		filename := "sgate-mesh-ca-" + record.ID + ".zip"
		if record.Kind == "ca" {
			if _, err = tls.X509KeyPair(files["ca.pem"], files["ca.key"]); err != nil {
				problem(w, 400, "CA 已过期、用途无效或公私钥不匹配")
				return
			}
		}
		if record.Kind == "node" {
			if _, err = validateNodeCertificateBundle(files["ca.pem"], files["node.pem"], files["node.key"], record.NodeID, time.Now()); err != nil {
				problem(w, 400, "节点证书已过期或文件不匹配")
				return
			}
			files["manifest.json"], _ = json.Marshal(nodeCertificateManifest{Version: 1, Kind: "sgate-mesh-node", NodeID: record.NodeID})
			filename = "sgate-mesh-node-" + record.NodeID + ".zip"
		}
		data, e := writeCertificateArchive(files)
		if e != nil {
			problem(w, 500, "无法打包证书")
			return
		}
		defer clear(data)
		audit(record)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(200)
		_, _ = w.Write(data)
	default:
		problem(w, 400, "无效的证书管理操作")
	}
}
