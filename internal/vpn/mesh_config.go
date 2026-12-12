package vpn

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// MeshMember authorizes a certificate identity, endpoints and relay role. IP
// and Pool are legacy static ownership fields; new configurations learn them
// from signed announcements. The local identity can be synthesized at startup.
type MeshMember struct {
	Connect string `json:"connect,omitempty"` // auto (legacy ID ordering), active, passive.

	Key       string       `json:"key,omitempty"`
	ID        string       `json:"id"`
	Relay     bool         `json:"relay,omitempty"`
	IP        netip.Addr   `json:"ip"`
	Pool      netip.Prefix `json:"pool"`
	Endpoint  string       `json:"endpoint"`
	Endpoints []string     `json:"endpoints,omitempty"`
}

type MeshConfig struct {
	access          *meshAccessPolicy
	accessRuntime   *meshAccessRuntime
	accessSynthetic map[string]bool
	AccessPath      string
	LocalNetwork    netip.Prefix
	LocalIP         netip.Addr
	LocalRelay      bool
	addresses       *meshAddressState
	ID              string
	Listen          string
	UDPListen       string
	TCPListen       string
	Members         []MeshMember
	TLS             *tls.Config
	revision        [32]byte
	InternetEgress  bool
}

func LoadMesh(id, listen, members, ca, cert, key string, egress bool) (*MeshConfig, error) {
	// Initial setup can configure the local node before adding any peers.
	// Explicit paths remain strict so missing or corrupt files are visible.
	nodes := []MeshMember{}
	if members != "" {
		f, err := os.Open(members)
		if err != nil {
			return nil, invalidFields("读取组网成员表失败："+err.Error(), "vpn-mesh-members-file")
		}
		defer f.Close()
		d := json.NewDecoder(io.LimitReader(f, 1<<20))
		d.DisallowUnknownFields()
		if err = d.Decode(&nodes); err != nil {
			return nil, invalidFields("组网成员表格式无效："+err.Error(), "vpn-mesh-members-file")
		}
		var trailing any
		if err = d.Decode(&trailing); err != io.EOF || nodes == nil {
			return nil, invalidFields("组网成员表必须是一个 JSON 数组。", "vpn-mesh-members-file")
		}
	}
	b, err := os.ReadFile(ca)
	if err != nil {
		return nil, invalidFields("读取组网 CA 失败："+err.Error(), "vpn-mesh-ca")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, invalidFields("组网 CA 中没有有效证书。", "vpn-mesh-ca")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		fields := []string{"vpn-mesh-cert", "vpn-mesh-key"}
		var pathError *os.PathError
		if errors.As(err, &pathError) {
			if pathError.Path == cert {
				fields = []string{"vpn-mesh-cert"}
			} else if pathError.Path == key {
				fields = []string{"vpn-mesh-key"}
			}
		}
		return nil, invalidFields("组网证书或私钥无法加载："+err.Error(), fields...)
	}
	revision := sha256.Sum256(b)
	return &MeshConfig{revision: revision, ID: id, Listen: listen, Members: nodes, InternetEgress: egress,
		TLS: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}}, nil
}

func (m *MeshConfig) local() MeshMember {
	if m.addresses != nil {
		return m.addresses.local
	}
	for _, n := range m.Members {
		if n.ID == m.ID {
			return n
		}
	}
	return MeshMember{}
}
func (m *MeshConfig) owner(ip netip.Addr) (MeshMember, bool) {
	nodes := m.Members
	if m.addresses != nil {
		nodes = m.addresses.table.Load().members
	}
	for _, n := range nodes {
		if n.IP == ip || n.Pool.Contains(ip) {
			return n, true
		}
	}
	return MeshMember{}, false
}
func (m *MeshConfig) validate(network netip.Prefix) error {
	if len(m.Members) == 0 || len(m.Members) > 64 || m.ID == "" {
		return invalidFields("组网需要节点 ID 和 1～64 个成员。", "vpn-mesh-node-id", "vpn-mesh-members-file")
	}
	if m.Listen == "" && m.UDPListen == "" && m.TCPListen == "" {
		return invalidFields("组网至少需要开启一个 QUIC、UDP 或 TCP/WSS 监听。", "vpn-mesh-listen", "vpn-mesh-udp-listen", "vpn-mesh-tcp-listen")
	}
	for index, addr := range []string{m.Listen, m.UDPListen, m.TCPListen} {
		if addr != "" {
			_, port, err := net.SplitHostPort(addr)
			n, parseErr := strconv.Atoi(port)
			if err != nil || parseErr != nil || n < 0 || n > 65535 {
				return invalidFields("组网监听地址或端口无效。", []string{"vpn-mesh-listen", "vpn-mesh-udp-listen", "vpn-mesh-tcp-listen"}[index])
			}
		}
	}
	if m.TLS == nil || m.TLS.InsecureSkipVerify || len(m.TLS.Certificates) != 1 || len(m.TLS.Certificates[0].Certificate) == 0 || m.TLS.Certificates[0].PrivateKey == nil || m.TLS.RootCAs == nil || m.TLS.ClientCAs == nil {
		return invalidFields("组网需要有效的节点证书、私钥和可信 CA。", "vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key")
	}
	leaf, err := x509.ParseCertificate(m.TLS.Certificates[0].Certificate[0])
	if err != nil {
		return invalidFields("组网节点证书无效："+err.Error(), "vpn-mesh-cert")
	}
	if err = leaf.VerifyHostname(m.ID); err != nil {
		return invalidFields(fmt.Sprintf("组网证书身份与节点 ID 不匹配：%v", err), "vpn-mesh-node-id", "vpn-mesh-cert")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != m.ID {
		return invalidFields("组网证书必须只包含与本节点 ID 相同的 DNS SAN。", "vpn-mesh-node-id", "vpn-mesh-cert")
	}
	intermediates := x509.NewCertPool()
	for _, der := range m.TLS.Certificates[0].Certificate[1:] {
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return invalidFields("组网证书链无效："+e.Error(), "vpn-mesh-cert")
		}
		intermediates.AddCert(cert)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: m.TLS.RootCAs, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return invalidFields(fmt.Sprintf("组网证书校验失败，请检查 CA、有效期及双向认证用途：%v", err), "vpn-mesh-cert", "vpn-mesh-ca")
		}
	}
	if err := m.validateMembers(network); err != nil {
		return invalidFields("组网成员表与 VPN 网段不一致或成员参数无效："+err.Error(), "vpn-mesh-members-file", "vpn-network")
	}
	return nil
}

func (m *MeshConfig) validateMembers(network netip.Prefix) error {
	if len(m.Members) < 1 || len(m.Members) > 64 {
		return errors.New("mesh requires 1..64 members")
	}
	ids := map[string]bool{}
	for i, n := range m.Members {
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`).MatchString(n.ID) || len(n.ID) > 253 || ids[n.ID] || ((n.IP.IsValid() || n.Pool.IsValid()) && ((!n.IP.Is4() || n.IP.IsUnspecified() || n.IP.IsMulticast() || (network.IsValid() && !meshHost(network, n.IP))) || !n.Pool.IsValid() || !n.Pool.Addr().Is4() || n.Pool != n.Pool.Masked() || (network.IsValid() && n.Pool.Bits() < network.Bits()) || n.Pool.Bits() > 30 || (network.IsValid() && !network.Contains(n.Pool.Addr())))) {
			return errors.New("invalid or duplicate mesh member/address pool")
		}
		if n.Key != "" {
			key, e := hex.DecodeString(n.Key)
			if e != nil || len(key) != 32 {
				return errors.New("mesh member access KEY must be 256-bit hexadecimal")
			}
		}
		ids[n.ID] = true
		if n.Connect != "" && n.Connect != "auto" && n.Connect != "active" && n.Connect != "passive" {
			return errors.New("mesh connect must be auto, active or passive")
		}
		endpoints := n.endpoints()
		if (len(endpoints) == 0 && n.Connect != "passive" && !(m.addresses != nil && n.ID == m.ID)) || len(endpoints) > 8 {
			return errors.New("mesh member requires 1..8 endpoints")
		}
		seen := map[string]bool{}
		for _, raw := range endpoints {
			wire, address, err := meshEndpoint(raw)
			endpoint, parseErr := netip.ParseAddrPort(address)
			if err != nil || parseErr != nil || endpoint.Port() == 0 || !endpoint.Addr().Is4() || endpoint.Addr().IsUnspecified() || endpoint.Addr().IsMulticast() || network.Contains(endpoint.Addr()) || seen[wire+":"+address] {
				return errors.New("mesh endpoints require unique QUIC/UDP/TCP/WSS IPv4 endpoints outside the overlay")
			}
			seen[wire+":"+address] = true
		}
		for _, other := range m.Members {
			if n.Pool.Contains(other.IP) {
				return errors.New("mesh node address overlaps a client pool")
			}
		}
		for _, other := range m.Members[:i] {
			if (n.IP.IsValid() && n.IP == other.IP) || n.Pool.Overlaps(other.Pool) || meshEndpointsOverlap(n, other) {
				return errors.New("overlapping mesh addresses, endpoints or pools")
			}
		}
	}
	if m.ID != "" && !ids[m.ID] {
		return errors.New("local mesh node is absent from members")
	}
	return nil
}

// DecodeMeshMembers validates file structure independently of a node's pending
// network and certificate settings. Full cross-file checks happen on VPN apply.
func DecodeMeshMembers(data []byte) ([]MeshMember, error) {
	var members []MeshMember
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&members); err != nil {
		return nil, err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF || members == nil {
		return nil, errors.New("mesh members must contain one JSON array")
	}
	// An empty file means no configured remote peers. Address setup adds the
	// local member before runtime validation; inbound grants remain separate.
	if len(members) == 0 {
		return members, nil
	}
	m := &MeshConfig{Members: members}
	if err := m.validateMembers(netip.Prefix{}); err != nil {
		return nil, err
	}
	return members, nil
}

func (n MeshMember) connectionMode() string {
	if n.Connect == "" {
		return "auto"
	}
	return n.Connect
}
func (n MeshMember) dialsFrom(local string) bool {
	return n.ID != local && (n.Connect == "active" || n.connectionMode() == "auto" && local < n.ID)
}

func (n MeshMember) endpoints() []string {
	if n.Endpoint == "" {
		return n.Endpoints
	}
	return append([]string{n.Endpoint}, n.Endpoints...)
}

func meshEndpoint(raw string) (string, string, error) {
	if !strings.Contains(raw, "://") {
		return "quic", raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", err
	}
	if (u.Scheme != "quic" && u.Scheme != "udp" && u.Scheme != "tcp" && u.Scheme != "wss") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && !(u.Scheme == "wss" && u.Path == "/mesh")) {
		return "", "", errors.New("invalid mesh endpoint scheme or path")
	}
	return u.Scheme, u.Host, nil
}

func meshEndpointsOverlap(a, b MeshMember) bool {
	for _, x := range a.endpoints() {
		xw, xa, _ := meshEndpoint(x)
		for _, y := range b.endpoints() {
			yw, ya, _ := meshEndpoint(y)
			if (xw == yw || ((xw == "tcp" || xw == "wss") && (yw == "tcp" || yw == "wss")) || ((xw == "quic" || xw == "udp") && (yw == "quic" || yw == "udp"))) && xa == ya {
				return true
			}
		}
	}
	return false
}

func meshHost(network netip.Prefix, ip netip.Addr) bool {
	return ip.Is4() && network.Contains(ip) && ip != network.Addr() && ip != lastIP(network)
}
func lastIP(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n |= uint32(1<<(32-p.Bits())) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}
func (c Config) gateway() netip.Addr {
	if c.Mesh != nil {
		return c.Mesh.local().IP
	}
	return c.Network.Addr().Next()
}
func (c Config) clientIPValid(ip netip.Addr) bool {
	if c.Mesh != nil {
		n := c.Mesh.local()
		return n.Pool.Contains(ip) && ip != n.Pool.Addr() && ip != lastIP(n.Pool) && ip != n.IP
	}
	return validClientIP(c.Network, ip)
}

func (c Config) meshNode(ip netip.Addr) bool {
	if c.Mesh != nil {
		n, ok := c.Mesh.owner(ip)
		return ok && n.IP == ip
	}
	return false
}

func validGateway(network netip.Prefix, raw string) bool {
	ip, e := netip.ParseAddr(raw)
	return e == nil && meshHost(network, ip)
}

func validAssignment(network netip.Prefix, ip netip.Addr, gateway string) bool {
	return meshHost(network, ip) && ip.String() != gateway
}
