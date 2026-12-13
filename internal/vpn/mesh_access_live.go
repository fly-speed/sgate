package vpn

import (
	"crypto/sha256"
	"errors"
	"strings"
	"sync/atomic"
)

type meshAccessSnapshot struct {
	policy  *meshAccessPolicy
	members []MeshMember
}
type meshAccessRuntime struct {
	snapshot atomic.Pointer[meshAccessSnapshot]
}

func (m *MeshConfig) accessPolicy() *meshAccessPolicy {
	if m.accessRuntime != nil {
		if value := m.accessRuntime.snapshot.Load(); value != nil {
			return value.policy
		}
	}
	return m.access
}
func (m *MeshConfig) accessMembers() []MeshMember {
	if m.accessRuntime != nil {
		if value := m.accessRuntime.snapshot.Load(); value != nil {
			return value.members
		}
	}
	return m.Members
}
func (m *MeshConfig) baseMembers() []MeshMember {
	nodes := make([]MeshMember, 0, len(m.Members))
	for _, n := range m.Members {
		if !m.accessSynthetic[n.ID] {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

// Prepare a complete immutable replacement before touching disk or live state.
func (m *MeshConfig) WithAccess(data []byte) (*MeshConfig, error) {
	rows, err := DecodeMeshAccess(data)
	if err != nil {
		return nil, err
	}
	next := *m
	next.Members = m.baseMembers()
	next.accessSynthetic = map[string]bool{}
	next.accessRuntime = &meshAccessRuntime{}
	policy := &meshAccessPolicy{grants: map[string]MeshAccessGrant{}, revision: sha256.Sum256(data)}
	seen := map[string]bool{}
	for _, n := range next.Members {
		seen[n.ID] = true
	}
	for _, grant := range rows {
		if grant.ID == m.ID {
			return nil, errors.New("接入授权不能使用本节点 ID。")
		}
		grant.Key = strings.ToLower(grant.Key)
		policy.grants[grant.ID] = grant
		if !seen[grant.ID] {
			seen[grant.ID] = true
			next.Members = append(next.Members, MeshMember{ID: grant.ID, Relay: grant.Relay})
			next.accessSynthetic[grant.ID] = true
		}
	}
	if m.addresses != nil {
		for _, member := range m.addresses.table.Load().members {
			seen[member.ID] = true
		}
	}
	if len(seen) > 64 {
		return nil, errors.New("组网成员与接入授权合计不能超过 64 个节点。")
	}
	next.access = policy
	return &next, nil
}
func (p *Prepared) WithMeshAccess(data []byte) (*Prepared, error) {
	if p == nil || p.Role != "server" || p.Config.Mesh == nil {
		return nil, errors.New("服务节点组网未启用")
	}
	mesh, err := p.Config.Mesh.WithAccess(data)
	if err != nil {
		return nil, err
	}
	next := *p
	next.Config = p.Config
	next.Config.Mesh = mesh
	next.Fingerprint = next.serverFingerprint()
	return &next, nil
}

// Called after a successful atomic file save. No listener, TUN or unrelated
// session is restarted. The same snapshot drives all transports and probes.
func (s *Server) UpdateMeshAccess(next *MeshConfig) {
	if s.mesh == nil || next == nil {
		return
	}
	m := s.mesh
	m.mu.Lock()
	m.s.cfg.Mesh.accessRuntime.snapshot.Store(&meshAccessSnapshot{policy: next.access, members: next.Members})
	if state := m.s.cfg.Mesh.addresses; state != nil {
		state.mu.Lock()
		m.s.cfg.Mesh.rebuildAddressTableLocked()
		state.mu.Unlock()
	}
	var revoked []*overlayLink
	for id, link := range m.links {
		if link.meshGrant == nil {
			continue
		} // Receiver-only authenticated outbound session.
		grant, ok := next.access.grants[id]
		if !ok || grant != *link.meshGrant {
			revoked = append(revoked, link)
			delete(m.links, id)
			delete(m.initiators, id)
		}
	}
	m.rebuildRoutesLocked()
	m.mu.Unlock()
	for _, link := range revoked {
		link.conn.CloseWithError(0, "mesh access grant changed or revoked")
	}
	m.publishTopology()
}
