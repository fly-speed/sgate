package vpn

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestMeshPathTieBreak(t *testing.T) {
	// The smaller first hop and smaller last relay are on different paths.
	for _, tc := range []struct {
		src       string
		win, lose []string
	}{
		{"A3", []string{"B3", "D3", "D2"}, []string{"C3", "C2", "D2"}},
		{"D2", []string{"D3", "B3", "A3"}, []string{"C2", "C3", "A3"}},
		{"A1", []string{"A3", "B3", "D3", "D2"}, []string{"A3", "C3", "C2", "D2"}},
		{"D2", []string{"D3", "B3", "A3", "A1"}, []string{"C2", "C3", "A3", "A1"}},
		{"A3", []string{"D3", "D2"}, []string{"B3", "D3", "D2"}},
	} {
		if !meshPathLess(tc.src, tc.win, tc.lose) || meshPathLess(tc.src, tc.lose, tc.win) || meshPathLess(tc.src, tc.win, tc.win) {
			t.Fatalf("unstable preference: %+v", tc)
		}
	}
}

func TestMeshFourCloudRedundancy(t *testing.T) {
	const count = 12
	const (
		A1 = iota
		A2
		A3
		B1
		B2
		B3
		C1
		C2
		C3
		D1
		D2
		D3
	)
	labels := [count]string{"A1", "A2", "A3", "B1", "B2", "B3", "C1", "C2", "C3", "D1", "D2", "D3"}
	// Fixture certificate names are node-0.test, node-1.test, node-10.test, ...
	// Assign them in lexical order so tie breaks match the website's labels.
	idx := [count]int{0, 1, 10, 11, 2, 3, 4, 5, 6, 7, 8, 9}
	relay := func(i int) bool { return i%3 != 0 }
	type edge struct{ from, to int }
	links := []edge{
		{A1, A2}, {A1, A3}, {A2, A3}, {B1, B2}, {B1, B3}, {B2, B3},
		{C1, C2}, {C1, C3}, {C2, C3}, {D1, D2}, {D1, D3}, {D2, D3},
		{A3, D3}, {A2, B2}, {A3, B3}, {A3, C3}, {B3, D3}, {C3, D3}, {C2, D2}, {C3, B3},
	}
	var grants [count][]MeshAccessGrant
	var ids [count]string
	withGrants := func(c *MeshConfig, g []MeshAccessGrant) *MeshConfig {
		t.Helper()
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		next, err := c.WithAccess(raw)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	nodes, _, devices := meshFixtureWithSetup(t, count, false, func(nodes []*Server) {
		for a, i := range idx {
			ids[a] = nodes[i].cfg.Mesh.ID
		}
		for a, i := range idx {
			s := nodes[i]
			c := s.cfg.Mesh
			var active []MeshMember
			grants[a] = []MeshAccessGrant{}
			for k, e := range links {
				key := fmt.Sprintf("%064x", k+1)
				if a == e.from {
					p := c.Members[idx[e.to]]
					p.Relay = relay(e.to)
					p.Key = key
					active = append(active, p)
				}
				if a == e.to {
					grants[a] = append(grants[a], MeshAccessGrant{ID: ids[e.from], IP: "127.0.0.1", Key: key, Relay: relay(e.from)})
				}
			}
			c.Members = active
			*c = *withGrants(c, grants[a])
			c.LocalRelay = relay(a)
			if err := c.ConfigureAddresses(s.cfg.Network, fmt.Sprintf("10.77.%d.0/24", a/3*10+a%3+1), ""); err != nil {
				t.Fatal(err)
			}
		}
	}, "quic")
	type matrix [count][count][]string
	// Rank the 20 undirected edges independently of the production comparator.
	// The most significant differing bit favors the smallest differing edge.
	ranked := slices.Clone(links)
	for i, e := range ranked {
		ranked[i] = edge{min(e.from, e.to), max(e.from, e.to)}
	}
	slices.SortFunc(ranked, func(x, y edge) int { return cmp.Compare(x.from*count+x.to, y.from*count+y.to) })
	var bit [count][count]uint64
	for i, e := range ranked {
		bit[e.from][e.to] = 1 << (len(ranked) - 1 - i)
		bit[e.to][e.from] = bit[e.from][e.to]
	}
	check := func(phase string, down edge) {
		t.Helper()
		// Independent all-pairs shortest distances, excluding business nodes as transit.
		var dist [count][count]int
		var best [count][count]uint64
		for i := range dist {
			for j := range dist[i] {
				if i != j {
					dist[i][j] = count
				}
			}
		}
		for _, e := range links {
			if e != down {
				dist[e.from][e.to] = 1
				dist[e.to][e.from] = 1
				best[e.from][e.to], best[e.to][e.from] = bit[e.from][e.to], bit[e.to][e.from]
			}
		}
		for k := range dist {
			if relay(k) {
				for i := range dist {
					for j := range dist {
						hops, mask := dist[i][k]+dist[k][j], best[i][k]|best[k][j]
						if hops < dist[i][j] || hops == dist[i][j] && mask > best[i][j] {
							dist[i][j], best[i][j] = hops, mask
						}
					}
				}
			}
		}
		var paths matrix
		snapshot := func() error {
			for a, i := range idx {
				for b, id := range ids {
					if a == b {
						continue
					}
					r, ok := nodes[i].mesh.route(id)
					if !ok || r.hops != dist[a][b] || len(r.path) != r.hops || r.next != r.path[0] || r.path[r.hops-1] != id {
						return fmt.Errorf("%s to %s want %d hops, got %v", labels[a], labels[b], dist[a][b], r.path)
					}
					paths[a][b] = r.path
				}
			}
			for a := range idx {
				for b, p := range paths[a] {
					if a == b {
						continue
					}
					via := slices.Index(ids[:], p[0])
					if via < 0 || dist[a][via] != 1 || !slices.Equal(p[1:], paths[via][b]) || len(p) > 1 && !relay(via) {
						return fmt.Errorf("invalid next hop or suffix %s %v", labels[a], p)
					}
					if bit[a][via]|best[via][b] != best[a][b] {
						return fmt.Errorf("waiting for preferred route %s to %s, got %v", labels[a], labels[b], p)
					}
					for k := 0; k < len(p)-1; k++ {
						if p[k] != paths[b][a][len(p)-2-k] {
							return fmt.Errorf("asymmetric %v and %v", p, paths[b][a])
						}
					}
				}
			}
			return nil
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			err := snapshot()
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %v", phase, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		stable := paths
		if down == (edge{A3, D3}) && !slices.Equal(paths[A1][D2], []string{ids[A3], ids[B3], ids[D3], ids[D2]}) {
			t.Fatalf("unexpected detour %v", paths[A1][D2])
		}
		// Force another advertisement round and check that refresh and actual
		// forwarding leave all choices stable, including after each restoration.
		for _, s := range nodes {
			s.mesh.publishTopology()
		}
		verify := func() {
			t.Helper()
			if err := snapshot(); err != nil {
				t.Fatalf("%s after convergence: %v", phase, err)
			}
			for a := range paths {
				for b, p := range paths[a] {
					if !slices.Equal(p, stable[a][b]) {
						t.Fatalf("%s unstable %s to %s: %v", phase, labels[a], labels[b], p)
					}
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
		verify()
		for a, i := range idx {
			for b, j := range idx {
				if a == b {
					continue
				}
				p := ipPacket(nodes[i].cfg.gateway().String(), nodes[j].cfg.gateway().String(), 100)
				want := bytes.Clone(p)
				for h := 1; h < dist[a][b]; h++ {
					meshTransitPacket(want, bytes.Clone(want))
				}
				devices[i].out <- p
				select {
				case got := <-devices[j].in:
					if !bytes.Equal(got, want) {
						t.Fatalf("%s %s to %s packet or TTL mismatch", phase, labels[a], labels[b])
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("%s %s to %s delivery failed on %v", phase, labels[a], labels[b], paths[a][b])
				}
			}
		}
		verify()
		t.Logf("%s: 132 directions delivered", phase)
	}
	check("initial", edge{})
	for _, e := range links {
		s := nodes[idx[e.to]]
		name := labels[e.from] + "-" + labels[e.to]
		g := slices.DeleteFunc(slices.Clone(grants[e.to]), func(v MeshAccessGrant) bool { return v.ID == ids[e.from] })
		s.UpdateMeshAccess(withGrants(s.cfg.Mesh, g))
		check(name+" down", e)
		s.UpdateMeshAccess(withGrants(s.cfg.Mesh, grants[e.to]))
		check(name+" restored", edge{})
	}
}
