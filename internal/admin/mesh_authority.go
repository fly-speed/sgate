package admin

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// issueMeshIdentity uses the private authority installed out of band. Only
// public certificates and newly issued node paths leave this function.
func issueMeshIdentity(base, id string, caPEM, caKeyPEM []byte, now time.Time) (result meshIdentityResult, err error) {
	if _, message := validateVPNServerFile("vpn-mesh-ca", string(caPEM)); message != "" {
		return result, errors.New(message)
	}
	pair, err := tls.X509KeyPair(caPEM, caKeyPEM)
	if err != nil {
		return result, err
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return result, err
	}
	if !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return result, errors.New("invalid or expired signing CA")
	}
	result, err = createMeshIdentity(base, id, "csr", nil, now)
	if err != nil {
		return result, err
	}
	dir := filepath.Dir(result.Files["vpn-mesh-key"].Path)
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	block, _ := pem.Decode([]byte(result.CSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return result, err
	}
	if err = csr.CheckSignature(); err != nil {
		return result, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return result, err
	}
	serial.Add(serial, big.NewInt(1))
	expires := now.AddDate(1, 0, 0)
	if ca.NotAfter.Before(expires) {
		expires = ca.NotAfter
	}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id}, DNSNames: []string{id}, NotBefore: now.Add(-5 * time.Minute), NotAfter: expires, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if leaf.NotBefore.Before(ca.NotBefore) {
		leaf.NotBefore = ca.NotBefore
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return result, errors.New("unsupported CA signing key")
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, signer)
	if err != nil {
		return result, err
	}
	certPath := filepath.Join(dir, "node.pem")
	if err = exclusiveFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return result, err
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err = exclusiveFile(caPath, caPEM); err != nil {
		return result, err
	}
	result.Mode = "existing-ca"
	result.CSR = ""
	result.CAPEM = string(caPEM)
	result.Expires = expires.UTC().Format(time.RFC3339)
	result.Files["vpn-mesh-ca"] = vpnServerFile{Path: caPath, Revision: vpnServerFileRevision(caPath)}
	result.Files["vpn-mesh-cert"] = vpnServerFile{Path: certPath, Revision: vpnServerFileRevision(certPath)}
	return result, nil
}
