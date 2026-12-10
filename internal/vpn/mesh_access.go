package vpn

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
)

// Each receiving node owns its own inbound grants. Outbound member keys are
// the independently issued grants of the destination node, never TLS keys.
type MeshAccessGrant struct {
	ID  string `json:"id"`
	IP  string `json:"ip"`
	Key string `json:"key"`
}
type meshAccessPolicy struct {
	grants   map[string]MeshAccessGrant
	revision [32]byte
}

func DecodeMeshAccess(data []byte) ([]MeshAccessGrant, error) {
	var rows []MeshAccessGrant
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&rows); err != nil {
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("access file must be one JSON array")
	}
	if rows == nil {
		return nil, errors.New("access file must be a JSON array")
	}
	if len(rows) > 64 {
		return nil, errors.New("too many mesh access grants")
	}
	ids, keys := map[string]bool{}, map[string]bool{}
	for _, r := range rows {
		ip, err := netip.ParseAddr(r.IP)
		key, e := hex.DecodeString(r.Key)
		if !meshProbeIdentity.MatchString(r.ID) || len(r.ID) > 253 || ids[r.ID] || err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || e != nil || len(key) != 32 || keys[strings.ToLower(r.Key)] {
			return nil, errors.New("mesh access requires unique node IDs, IPv4 source addresses and unique 256-bit keys")
		}
		ids[r.ID] = true
		keys[strings.ToLower(r.Key)] = true
	}
	return rows, nil
}
func (m *MeshConfig) LoadAccess(path string) error {
	// No grants yet: permit local initialization but authorize nobody.
	data := []byte("[]")
	if path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return invalidFields("无法读取组网接入授权文件。", "vpn-mesh-access-file")
		}
	}
	defer clear(data)
	rows, err := DecodeMeshAccess(data)
	if err != nil {
		return invalidFields("组网接入授权无效：节点 ID、来源 IPv4 和独立 64 位十六进制 KEY 必须合法。", "vpn-mesh-access-file")
	}
	policy := &meshAccessPolicy{grants: map[string]MeshAccessGrant{}, revision: sha256.Sum256(data)}
	for _, r := range rows {
		policy.grants[r.ID] = r
	}
	for _, n := range m.Members {
		if n.ID == m.ID {
			continue
		}
		key, e := hex.DecodeString(n.Key)
		if e != nil || len(key) != 32 {
			return invalidFields("请为每个远端成员填写由对端签发的接入 KEY。", "vpn-mesh-members-file")
		}
	}
	m.access = policy
	return nil
}
func meshSourceIP(address net.Addr) (netip.Addr, error) {
	if address == nil {
		return netip.Addr{}, errors.New("missing source address")
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(host)
	return ip.Unmap(), err
}
func (m *MeshConfig) accessGrant(id string, address net.Addr) (MeshAccessGrant, error) {
	r, ok := m.access.grants[id]
	ip, err := meshSourceIP(address)
	if !ok || err != nil || ip.String() != r.IP {
		return MeshAccessGrant{}, errors.New("mesh access rejected: node identity or external source IP is not authorized")
	}
	return r, nil
}
func meshNonce() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
func meshAccessProof(key, domain, from, to, challenge string) string {
	raw, e := hex.DecodeString(key)
	if e != nil || len(raw) != 32 {
		return ""
	}
	h := hmac.New(sha256.New, raw)
	h.Write([]byte(domain + "\x00" + from + "\x00" + to + "\x00" + challenge))
	return hex.EncodeToString(h.Sum(nil))
}
func verifyMeshAccessProof(key, domain, from, to, challenge, proof string) bool {
	want := meshAccessProof(key, domain, from, to, challenge)
	return len(want) == 64 && len(proof) == 64 && subtle.ConstantTimeCompare([]byte(want), []byte(proof)) == 1
}
func (m *MeshConfig) authenticateMesh(c *meshConnection, stream controlChannel, member MeshMember, local, remote meshHello) error {
	if m.access == nil && !remote.Access {
		return nil
	}
	if m.access == nil || !remote.Access || len(local.Nonce) != 64 || len(remote.Nonce) != 64 {
		return errors.New("mesh IP/key authentication required on both nodes")
	}
	grant, err := m.accessGrant(member.ID, c.RemoteAddr())
	if err != nil {
		return err
	}
	// Write/read order is based on IDs, independent of transport direction.
	own := struct {
		Proof string `json:"proof"`
	}{meshAccessProof(member.Key, "mesh-session", m.ID, member.ID, remote.Nonce+local.Nonce)}
	var response struct {
		Proof string `json:"proof"`
	}
	if m.ID < member.ID {
		err = writeJSON(stream, own)
		if err == nil {
			err = readJSON(stream, &response)
		}
	} else {
		err = readJSON(stream, &response)
		if err == nil {
			err = writeJSON(stream, own)
		}
	}
	if err != nil {
		return err
	}
	if !verifyMeshAccessProof(grant.Key, "mesh-session", member.ID, m.ID, local.Nonce+remote.Nonce, response.Proof) {
		return errors.New("mesh access KEY authentication failed")
	}
	return nil
}

func meshProbeChallenge(state *tls.ConnectionState) string {
	key, err := state.ExportKeyingMaterial("EXPORTER-sgate-mesh-access-v1", nil, 32)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(key)
}
func meshCertificateID(t *tls.Config) string {
	if len(t.Certificates) == 0 || len(t.Certificates[0].Certificate) == 0 {
		return ""
	}
	c, e := x509.ParseCertificate(t.Certificates[0].Certificate[0])
	if e != nil || len(c.DNSNames) != 1 {
		return ""
	}
	return c.DNSNames[0]
}
