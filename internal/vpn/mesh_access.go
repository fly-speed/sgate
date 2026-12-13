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
	Relay bool   `json:"relay,omitempty"`
	ID    string `json:"id"`
	IP    string `json:"ip"`
	Key   string `json:"key"`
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
	next, err := m.WithAccess(data)
	if err != nil {
		return invalidFields("组网接入授权无效："+err.Error(), "vpn-mesh-access-file")
	}
	*m = *next
	m.AccessPath = path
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
	policy := m.accessPolicy()
	if policy == nil {
		return MeshAccessGrant{}, errors.New("mesh access authentication not configured")
	}
	r, ok := policy.grants[id]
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
func (m *MeshConfig) authenticateMesh(c *meshConnection, stream controlChannel, member MeshMember, local, remote meshHello, dial bool) error {
	if m.accessPolicy() == nil || !remote.Access || !local.ReceiverAuth || !remote.ReceiverAuth || len(local.Nonce) != 64 || len(remote.Nonce) != 64 {
		return errors.New("mesh receiver authentication required")
	}
	return m.authenticateReceiver(c, stream, member, local, remote, dial)
}

// Authenticate the connection initiator against the acceptor's grant only.
// TLS has already verified both certificate identities. Separate proof domains
// bind the shared grant to the direction, peer IDs and fresh session nonces.
func (m *MeshConfig) authenticateReceiver(c *meshConnection, stream controlChannel, member MeshMember, local, remote meshHello, dial bool) error {
	key := member.Key
	if !dial {
		grant, err := m.accessGrant(member.ID, c.RemoteAddr())
		if err != nil {
			return err
		}
		key = grant.Key
	}
	decoded, err := hex.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return errors.New("mesh initiator requires the receiver-issued access KEY")
	}
	clear(decoded)
	type response struct {
		Proof string `json:"proof"`
	}
	var peer response
	if dial {
		if err := writeJSON(stream, response{meshAccessProof(key, "mesh-initiator-v1", m.ID, member.ID, remote.Nonce+local.Nonce)}); err != nil {
			return err
		}
		if err := readJSON(stream, &peer); err != nil {
			return err
		}
		if !verifyMeshAccessProof(key, "mesh-acceptor-v1", member.ID, m.ID, local.Nonce+remote.Nonce, peer.Proof) {
			return errors.New("mesh receiver access KEY confirmation failed")
		}
		return nil
	}
	if err := readJSON(stream, &peer); err != nil {
		return err
	}
	if !verifyMeshAccessProof(key, "mesh-initiator-v1", member.ID, m.ID, local.Nonce+remote.Nonce, peer.Proof) {
		return errors.New("mesh access KEY authentication failed")
	}
	return writeJSON(stream, response{meshAccessProof(key, "mesh-acceptor-v1", m.ID, member.ID, remote.Nonce+local.Nonce)})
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
