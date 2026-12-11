package vpn

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMeshAccessLiveReloadAllTransports(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			key := strings.Repeat("a1", 32)
			nodes, _, devices := meshFixtureWithSetup(t, 2, false, func(nodes []*Server) {
				dynamicMeshSetup(t, false)(nodes)
				from, to := nodes[0].cfg.Mesh, nodes[1].cfg.Mesh
				for i := range from.Members {
					if from.Members[i].ID == to.ID {
						from.Members[i].Connect = "active"
						from.Members[i].Key = key
					}
				}
				if err := from.LoadAccess(""); err != nil {
					t.Fatal(err)
				}
				for _, n := range to.Members {
					if n.ID == to.ID {
						to.Members = []MeshMember{n}
						break
					}
				}
				path := filepath.Join(t.TempDir(), "grants.json")
				raw := []byte(fmt.Sprintf(`[{"id":%q,"ip":"127.0.0.1","key":%q}]`, from.ID, key))
				os.WriteFile(path, raw, 0600)
				if err := to.LoadAccess(path); err != nil {
					t.Fatal(err)
				}
			}, wire)
			from, to := nodes[0], nodes[1]
			member, _ := from.cfg.Mesh.authorizedMember(to.cfg.Mesh.ID)
			original := func() *overlayLink {
				to.mesh.mu.Lock()
				defer to.mesh.mu.Unlock()
				return to.mesh.links[from.cfg.Mesh.ID]
			}()
			update := func(raw string) {
				t.Helper()
				next, err := to.cfg.Mesh.WithAccess([]byte(raw))
				if err != nil {
					t.Fatal(err)
				}
				to.UpdateMeshAccess(next)
			}
			grant := func(ip, k string) string { return fmt.Sprintf(`[{"id":%q,"ip":%q,"key":%q}]`, from.cfg.Mesh.ID, ip, k) }
			// An unchanged key (including equivalent hex casing) never drops this link.
			update(grant("127.0.0.1", strings.ToUpper(key)))
			to.mesh.mu.Lock()
			same := to.mesh.links[from.cfg.Mesh.ID] == original
			to.mesh.mu.Unlock()
			if !same {
				t.Fatal("unchanged grant restarted the connection")
			}
			update("[]")
			to.mesh.mu.Lock()
			remaining := to.mesh.links[from.cfg.Mesh.ID]
			to.mesh.mu.Unlock()
			if remaining != nil {
				t.Fatal("revoked inbound link retained")
			}
			probe := func(k string) bool {
				return ProbeMeshEndpoints(context.Background(), member.ID, member.endpoints(), from.cfg.Mesh.TLS, k)[0].OK
			}
			if probe(key) {
				t.Fatal("deleted key still accepted by probe")
			}
			if _, known := to.cfg.Mesh.authorizedMember(from.cfg.Mesh.ID); known {
				t.Fatal("synthesized passive member not removed")
			}
			update(grant("127.0.0.2", key))
			if probe(key) {
				t.Fatal("wrong source IP accepted")
			}
			update(grant("127.0.0.1", key))
			if !probe(key) {
				t.Fatal("new grant not visible to probes")
			}
			deadline := time.Now().Add(15 * time.Second)
			for {
				to.mesh.mu.Lock()
				connected := to.mesh.links[from.cfg.Mesh.ID] != nil
				to.mesh.mu.Unlock()
				if connected {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("newly authorized passive member never reconnected")
				}
				time.Sleep(10 * time.Millisecond)
			}
			for _, pair := range [][2]int{{0, 1}, {1, 0}} {
				source, destination := nodes[pair[0]], nodes[pair[1]]
				await(t, "reconnected peer route and address", func() bool {
					owner, known := source.cfg.Mesh.owner(destination.cfg.gateway())
					_, routed := source.mesh.route(destination.cfg.Mesh.ID)
					return known && owner.ID == destination.cfg.Mesh.ID && routed
				})
				packet := ipPacket(nodes[pair[0]].cfg.gateway().String(), nodes[pair[1]].cfg.gateway().String(), 100)
				devices[pair[0]].out <- packet
				receivePacket(t, devices[pair[1]], packet)
			}
			rotated := strings.Repeat("b2", 32)
			update(grant("127.0.0.1", rotated))
			if probe(key) || !probe(rotated) {
				t.Fatal("rotated grant proof did not take effect")
			}
		})
	}
}

func TestMeshAccessLivePreservesOtherPeer(t *testing.T) {
	nodes, _, devices := meshFixtureWithSetup(t, 3, false, func(nodes []*Server) {
		dynamicMeshSetup(t, false)(nodes)
		for i, node := range nodes {
			node.cfg.Mesh.access = &meshAccessPolicy{grants: map[string]MeshAccessGrant{}}
			for j := range nodes {
				if i == j {
					continue
				}
				key := fmt.Sprintf("%064x", i*10+j+1)
				node.cfg.Mesh.access.grants[nodes[j].cfg.Mesh.ID] = MeshAccessGrant{ID: nodes[j].cfg.Mesh.ID, IP: "127.0.0.1", Key: key}
				nodes[j].cfg.Mesh.Members[i].Key = key
			}
		}
	}, "tcp")
	receiver, unchanged := nodes[2], nodes[1]
	receiver.mesh.mu.Lock()
	original := receiver.mesh.links[unchanged.cfg.Mesh.ID]
	receiver.mesh.mu.Unlock()
	grant := receiver.cfg.Mesh.access.grants[unchanged.cfg.Mesh.ID]
	raw := fmt.Sprintf(`[{"id":%q,"ip":%q,"key":%q}]`, grant.ID, grant.IP, grant.Key)
	next, err := receiver.cfg.Mesh.WithAccess([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	receiver.UpdateMeshAccess(next)
	receiver.mesh.mu.Lock()
	same := receiver.mesh.links[unchanged.cfg.Mesh.ID] == original
	revoked := receiver.mesh.links[nodes[0].cfg.Mesh.ID]
	receiver.mesh.mu.Unlock()
	if !same || revoked != nil {
		t.Fatal("revocation changed an unrelated link")
	}
	for _, pair := range [][2]int{{1, 2}, {2, 1}} {
		packet := ipPacket(nodes[pair[0]].cfg.gateway().String(), nodes[pair[1]].cfg.gateway().String(), 100)
		devices[pair[0]].out <- packet
		receivePacket(t, devices[pair[1]], packet)
	}
}

func TestMeshAccessLiveKeepsDiscoveredNodeLimit(t *testing.T) {
	mesh := &MeshConfig{ID: "self", Members: []MeshMember{{ID: "self"}}, addresses: &meshAddressState{}}
	var known []MeshMember
	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("known-%d", i)
		if i == 0 {
			id = "self"
		}
		known = append(known, MeshMember{ID: id})
	}
	mesh.addresses.table.Store(&meshAddressTable{members: known})
	raw := fmt.Sprintf(`[{"id":"new-peer","ip":"127.0.0.1","key":%q}]`, strings.Repeat("a1", 32))
	if _, err := mesh.WithAccess([]byte(raw)); err == nil {
		t.Fatal("grant bypassed the discovered-node limit")
	}
}
