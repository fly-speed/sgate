package vpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Real certificates and the signed address advertisement can exceed one DTLS
// control frame even though the small certificates in the basic fixture fit.
func TestMeshUDPLargeCertificateAdvertisement(t *testing.T) {
	nodes, _, devices := meshFixtureWithSetup(t, 2, false, func(nodes []*Server) {
		dynamicMeshSetup(t, false)(nodes)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		root := &x509.Certificate{SerialNumber: big.NewInt(99), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		for i, node := range nodes {
			mesh := node.cfg.Mesh
			private := mesh.TLS.Certificates[0].PrivateKey.(*ecdsa.PrivateKey)
			cert := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + i)), DNSNames: []string{mesh.ID}, Subject: pkix.Name{OrganizationalUnit: []string{strings.Repeat("x", 800)}}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
			leaf, err := x509.CreateCertificate(rand.Reader, cert, ca, private.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			// The listener's TLS clone shares the certificate slice and root pool.
			mesh.TLS.Certificates[0].Certificate[0] = leaf
			mesh.TLS.RootCAs.AddCert(ca)
			mesh.TLS.ClientCAs.AddCert(ca)
		}
	}, "udp")
	for _, pair := range [][2]int{{0, 1}, {1, 0}} {
		from, to := nodes[pair[0]], nodes[pair[1]]
		await(t, "large UDP signed address", func() bool {
			owner, ok := from.cfg.Mesh.owner(to.cfg.gateway())
			return ok && owner.ID == to.cfg.Mesh.ID
		})
		packet := ipPacket(from.cfg.gateway().String(), to.cfg.gateway().String(), 600)
		devices[pair[0]].out <- packet
		receivePacket(t, devices[pair[1]], packet)
	}
}
