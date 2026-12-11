package vpn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Address ownership is learned on the authenticated control plane. Forwarding
// reads immutable snapshots, without crypto, allocations or a per-packet lock.
type meshAddressTable struct{ members []MeshMember }
type meshAddressState struct {
	mu      sync.Mutex
	local   MeshMember
	table   atomic.Pointer[meshAddressTable]
	records map[string]*meshAddressAdvertisement
	own     *meshAddressAdvertisement
}
type meshAddressAdvertisement struct {
	ID           string       `json:"id"`
	Relay        bool         `json:"relay,omitempty"`
	Network      netip.Prefix `json:"network"`
	IP           netip.Addr   `json:"ip"`
	Issued       int64        `json:"issued"`
	Expires      int64        `json:"expires"`
	Certificates [][]byte     `json:"certificates"`
	Signature    []byte       `json:"signature"`
}

const meshAddressTTL = 120 * time.Second

// ConfigureAddresses enables signed discovery with a locally configured subnet.
// Empty values preserve legacy static member files.
func (m *MeshConfig) ConfigureAddresses(envelope netip.Prefix, prefix, ip string) error {
	dynamic := prefix != "" || ip != "" || len(m.Members) == 0
	for _, n := range m.Members {
		dynamic = dynamic || !n.IP.IsValid() || !n.Pool.IsValid()
	}
	if !dynamic {
		return nil
	} // Existing static member files remain supported.
	p, err := netip.ParsePrefix(prefix)
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < envelope.Bits() || p.Bits() > 30 || !envelope.Contains(p.Addr()) {
		return invalidFields("请设置本节点独立地址段，必须位于 vpn-network 内且为规范 IPv4 子网。", "vpn-mesh-network", "vpn-network")
	}
	addr := p.Addr().Next()
	if ip != "" {
		addr, err = netip.ParseAddr(ip)
	}
	if err != nil || !meshHost(p, addr) || !meshHost(envelope, addr) {
		return invalidFields("本节点 VPN IP 必须是本节点地址段内的可用主机地址。", "vpn-mesh-ip", "vpn-mesh-network")
	}
	m.LocalNetwork, m.LocalIP = p, addr
	local := MeshMember{ID: m.ID, IP: addr, Pool: p, Relay: m.LocalRelay}
	found := false
	nodes := append([]MeshMember(nil), m.Members...)
	for i, n := range nodes {
		if n.ID == m.ID {
			local.Endpoint, local.Endpoints = n.Endpoint, n.Endpoints
			// Relay capability is explicitly local in advertisement mode.
			found = true
		}
		// In advertisement mode, remote entries authorize identity/connectivity only.
		nodes[i].IP = netip.Addr{}
		nodes[i].Pool = netip.Prefix{}
	}
	if !found {
		nodes = append(nodes, MeshMember{ID: m.ID, Relay: local.Relay})
	}
	m.Members = nodes
	m.addresses = &meshAddressState{local: local, records: map[string]*meshAddressAdvertisement{}}
	m.addresses.table.Store(&meshAddressTable{members: []MeshMember{local}})
	return nil
}
func addressPayload(a *meshAddressAdvertisement) []byte {
	b, _ := json.Marshal(struct {
		Domain, ID      string
		Network         netip.Prefix
		IP              netip.Addr
		Issued, Expires int64
		Relay           bool
	}{"sgate-mesh-address-v1", a.ID, a.Network, a.IP, a.Issued, a.Expires, a.Relay})
	return b
}
func (m *MeshConfig) localAdvertisement(now time.Time) (*meshAddressAdvertisement, error) {
	state := m.addresses
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.own != nil && now.UnixNano()-state.own.Issued < int64(30*time.Second) {
		return state.own, nil
	}
	a := &meshAddressAdvertisement{Relay: state.local.Relay, ID: m.ID, IP: m.LocalIP, Network: m.LocalNetwork, Issued: now.UnixNano(), Expires: now.Add(meshAddressTTL).UnixNano(), Certificates: m.TLS.Certificates[0].Certificate}
	signer, ok := m.TLS.Certificates[0].PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("mesh certificate cannot sign address announcements")
	}
	payload := addressPayload(a)
	opts := crypto.SignerOpts(crypto.SHA256)
	digest := sha256.Sum256(payload)
	data := digest[:]
	if _, ok := signer.Public().(ed25519.PublicKey); ok {
		data = payload
		opts = crypto.Hash(0)
	}
	var err error
	a.Signature, err = signer.Sign(rand.Reader, data, opts)
	if err != nil {
		return nil, err
	}
	state.own = a
	return a, nil
}
func (m *MeshConfig) learnAddress(a *meshAddressAdvertisement, envelope netip.Prefix, now time.Time) (bool, error) {
	return m.learnAddressFrom(a, envelope, now, false)
}
func (m *MeshConfig) learnAddressFrom(a *meshAddressAdvertisement, envelope netip.Prefix, now time.Time, discover bool) (bool, error) {
	if m.addresses == nil || a == nil {
		return false, errors.New("mesh address announcements were not negotiated")
	}
	_, known := m.authorizedMember(a.ID)
	if (!known && !discover) || a.ID == m.ID || len(a.ID) > 253 || !meshProbeIdentity.MatchString(a.ID) {
		return false, errors.New("unknown mesh address owner")
	}
	if a.Issued > now.Add(30*time.Second).UnixNano() || a.Expires <= now.UnixNano() || a.Expires <= a.Issued || a.Expires-a.Issued > int64(meshAddressTTL) {
		return false, errors.New("expired or invalid mesh address announcement")
	}
	p := a.Network
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < envelope.Bits() || p.Bits() > 30 || !envelope.Contains(p.Addr()) || !meshHost(p, a.IP) {
		return false, errors.New("announced node address or subnet is outside vpn-network")
	}
	state := m.addresses
	state.mu.Lock()
	old := state.records[a.ID]
	if old != nil && a.Issued <= old.Issued {
		same := a.Issued == old.Issued && a.IP == old.IP && a.Network == old.Network && a.Expires == old.Expires && string(a.Signature) == string(old.Signature)
		state.mu.Unlock()
		if same || a.Issued < old.Issued {
			return false, nil
		}
		return false, errors.New("conflicting mesh address announcement sequence")
	}
	state.mu.Unlock()
	if len(a.Certificates) == 0 || len(a.Certificates) > 8 || len(a.Signature) > 1024 {
		return false, errors.New("invalid address signature material")
	}
	cert, err := x509.ParseCertificate(a.Certificates[0])
	if err != nil {
		return false, err
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != a.ID {
		return false, errors.New("address signer does not match node identity")
	}
	roots := x509.NewCertPool()
	for _, der := range a.Certificates[1:] {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return false, e
		}
		roots.AddCert(c)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err = cert.Verify(x509.VerifyOptions{Roots: m.TLS.RootCAs, Intermediates: roots, DNSName: a.ID, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return false, err
		}
	}
	payload := addressPayload(a)
	digest := sha256.Sum256(payload)
	valid := false
	switch key := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		valid = ecdsa.VerifyASN1(key, digest[:], a.Signature)
	case *rsa.PublicKey:
		valid = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], a.Signature) == nil
	case ed25519.PublicKey:
		valid = ed25519.Verify(key, payload, a.Signature)
	}
	if !valid {
		return false, errors.New("invalid mesh address signature")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if old = state.records[a.ID]; old != nil && a.Issued <= old.Issued {
		return false, nil
	}
	if !known {
		ids := map[string]bool{m.ID: true}
		for _, n := range m.accessMembers() {
			ids[n.ID] = true
		}
		for id := range state.records {
			ids[id] = true
		}
		if !ids[a.ID] && len(ids) >= 64 {
			return false, errors.New("too many discovered mesh nodes")
		}
	}
	for _, n := range state.table.Load().members {
		if n.ID != a.ID && (p.Overlaps(n.Pool) || p.Contains(n.IP) || n.Pool.Contains(a.IP) || a.IP == n.IP) {
			return false, fmt.Errorf("mesh address conflict: %s %s overlaps %s %s", a.ID, p, n.ID, n.Pool)
		}
	}
	// A decoded message has its own immutable storage; never mutate it after publish.
	state.records[a.ID] = a
	m.rebuildAddressTableLocked()
	return true, nil
}
func (m *MeshConfig) rebuildAddressTableLocked() {
	state := m.addresses
	members := []MeshMember{state.local}
	for id, record := range state.records {
		n, known := m.authorizedMember(id)
		if !known {
			n = MeshMember{ID: id, Connect: "passive"}
		}
		n.IP, n.Pool, n.Relay = record.IP, record.Network, n.Relay && record.Relay
		members = append(members, n)
	}
	state.table.Store(&meshAddressTable{members: members})
}
func (m *MeshConfig) authorizedMember(id string) (MeshMember, bool) {
	for _, n := range m.accessMembers() {
		if n.ID == id {
			return n, true
		}
	}
	return MeshMember{}, false
}
func (m *meshNetwork) setAddressError(id string, err error) {
	m.mu.Lock()
	if _, known := m.s.cfg.Mesh.member(id); !known && len(m.lastError) >= 64 {
		m.mu.Unlock()
		return
	}
	m.lastError[id] = err.Error()
	m.mu.Unlock()
}
func (m *meshNetwork) publishAddresses(links []*overlayLink) {
	cfg := m.s.cfg.Mesh
	if cfg.addresses == nil {
		return
	}
	own, err := cfg.localAdvertisement(time.Now())
	if err != nil {
		m.setAddressError(cfg.ID, err)
		return
	}
	ads := []*meshAddressAdvertisement{own}
	state := cfg.addresses
	state.mu.Lock()
	now := time.Now()
	changed := false
	for id, a := range state.records {
		if a.Expires <= now.UnixNano() {
			delete(state.records, id)
			changed = true
		}
	}
	if changed {
		cfg.rebuildAddressTableLocked()
	}
	if state.local.Relay {
		for id, a := range state.records {
			if route, ok := m.route(id); ok && route.hops == 1 {
				ads = append(ads, a)
			}
		}
	}
	state.mu.Unlock()
	for _, l := range links {
		for _, a := range ads {
			// Direct peers always receive our own refresh, even when a legacy
			// membership hash differs. Relayed announcements require routing.
			if a.ID != cfg.ID && !l.routing {
				continue
			}
			_ = l.control(peerMessage{Kind: "mesh-address", MeshAddress: a})
		}
	}
}
func (m *meshNetwork) receiveAddress(from MeshMember, a *meshAddressAdvertisement, named ...bool) error {
	if a == nil {
		return errors.New("unauthorized mesh address relay")
	}
	if a.ID != from.ID && !from.Relay {
		// A relay may serve peers with different trust policies. Ignore its
		// indirect announcements without disrupting this direct connection.
		return nil
	}
	if a.ID == m.s.cfg.Mesh.ID {
		return nil
	}
	discover := a.ID != from.ID && from.Relay && len(named) > 0 && named[0]
	changed, err := m.s.cfg.Mesh.learnAddressFrom(a, m.s.cfg.Network, time.Now(), discover)
	if err != nil {
		m.setAddressError(a.ID, err)
		return nil
	}
	if changed {
		m.mu.Lock()
		delete(m.lastError, a.ID)
		m.mu.Unlock()
		m.publishTopology()
	}
	return nil
}
