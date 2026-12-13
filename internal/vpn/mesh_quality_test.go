package vpn

import (
	"bytes"
	"slices"
	"testing"
	"time"
)

func TestMeshQualitySampling(t *testing.T) {
	now := time.Now()
	l := &overlayLink{started: now.Add(-5 * time.Second), meshQUIC: new(meshQUICMetrics)}
	m := l.meshQUIC
	m.rtt.Store(50000)
	m.sent.Store(1000)
	m.lost.Store(10)
	m.cwnd.Store(64 << 10)
	l.trafficTX.Store(5 << 20)
	l.measureQuality(now, true)
	v := l.quality.local
	if v.RTTMS != 50 || v.LossBP != 100 || v.AvailableKiB != 256 || v.TXKiB != 1024 {
		t.Fatal(v)
	}
	base := MeshQualitySnapshot{RTTMS: 50, TXKiB: 1024, AvailableKiB: 8192}
	for _, change := range []func(*MeshQualitySnapshot){
		func(x *MeshQualitySnapshot) { x.RTTMS += 50 },
		func(x *MeshQualitySnapshot) { x.LossBP = 200 },
		func(x *MeshQualitySnapshot) { x.AvailableKiB = 20 },
		func(x *MeshQualitySnapshot) { x.QueueMS = 20 },
	} {
		x := base
		change(&x)
		if x.score() <= base.score() {
			t.Fatal(x)
		}
	}
	l.measureQuality(now.Add(5*time.Second), true)
	if x := l.quality.local; x.LossBP != -1 || x.AvailableKiB != -1 || x.TXKiB != 0 || x.score() != 80 {
		t.Fatal(x)
	}
}
func TestMeshQualityDamping(t *testing.T) {
	var q meshQuality
	now := time.Now()
	sample := func(cost int) { now = now.Add(5 * time.Second); q.observe(cost, now) }
	for range 3 {
		sample(80)
	}
	for range 20 {
		sample(90)
		sample(70)
	}
	sample(400)
	sample(400)
	sample(80)
	if q.outgoing.Cost != 80 {
		t.Fatal("jitter or transient changed cost")
	}
	for range 3 {
		sample(160)
	}
	if q.outgoing.Cost != 160 {
		t.Fatal("degradation ignored")
	}
	for range 11 {
		sample(80)
	}
	if q.outgoing.Cost != 160 {
		t.Fatal("premature recovery")
	}
	sample(80)
	if q.outgoing.Cost != 80 {
		t.Fatal("did not recover")
	}
	q.receive(&meshMetric{Seq: 2, Score: 80, Cost: 100}, false, now)
	q.receive(&meshMetric{Seq: 1, Score: 80, Cost: 200}, false, now)
	q.receive(&meshMetric{Seq: 3, Score: 80, Cost: -1}, false, now)
	if q.outgoing.Cost != 100 {
		t.Fatal("old or malformed cost accepted")
	}
}

func TestMeshQualityReroute(t *testing.T) {
	nodes, _, dev := meshFixtureWithSetup(t, 4, false, func(nodes []*Server) {
		for i, s := range nodes {
			cfg := s.cfg.Mesh
			var keep []MeshMember
			for j, n := range cfg.Members {
				if i-j == 2 || j-i == 2 {
					continue
				}
				n.Relay = true
				keep = append(keep, n)
			}
			cfg.Members = keep
			cfg.LocalRelay = true
			if err := cfg.ConfigureAddresses(s.cfg.Network, cfg.local().Pool.String(), ""); err != nil {
				t.Fatal(err)
			}
		}
	}, "quic")
	// The worse direction (B to A) drives a shared A-B cost. Only change
	// observations; the live authenticated QUIC connections must stay up.
	a, b := nodes[0], nodes[1]
	id := func(i int) string { return nodes[i].cfg.Mesh.ID }
	now := time.Now()
	change := func(score int) {
		b.mesh.mu.Lock()
		link := b.mesh.links[id(0)]
		link.quality.outgoing.Seq++
		seq := link.quality.outgoing.Seq
		link.quality.outgoing.Score = score
		link.quality.outgoing.Cost = meshDefaultCost
		b.mesh.mu.Unlock()
		b.mesh.publishTopology()
		await(t, "peer score", func() bool {
			a.mesh.mu.Lock()
			defer a.mesh.mu.Unlock()
			return a.mesh.links[id(1)].quality.peer.Seq == seq
		})
		a.mesh.mu.Lock()
		l := a.mesh.links[id(1)]
		for range 14 {
			now = now.Add(5 * time.Second)
			l.quality.received = now
			l.measureQuality(now, true)
		}
		a.mesh.mu.Unlock()
		a.mesh.publishTopology()
	}
	check := func(path []int) {
		t.Helper()
		await(t, "symmetric weighted path", func() bool {
			rev := slices.Clone(path)
			slices.Reverse(rev)
			for _, p := range [][]int{path, rev} {
				for k := 0; k < len(p)-1; k++ {
					r, ok := nodes[p[k]].mesh.route(id(p[len(p)-1]))
					if !ok || r.next != id(p[k+1]) || r.hops != len(p)-k-1 {
						return false
					}
				}
			}
			return true
		})
		for _, pair := range [][2]int{{0, 1}, {1, 0}} {
			i, j := pair[0], pair[1]
			p := ipPacket(nodes[i].cfg.gateway().String(), nodes[j].cfg.gateway().String(), 100)
			want := bytes.Clone(p)
			for h := 2; h < len(path); h++ {
				meshTransitPacket(want, bytes.Clone(want))
			}
			dev[i].out <- p
			receivePacket(t, dev[j], want)
		}
	}
	check([]int{0, 1})
	change(400)
	check([]int{0, 3, 2, 1})
	for _, n := range a.MeshNodes() {
		if n.ID == id(1) && (n.Connections != 1 || n.Traffic == nil || n.Hops != 3) {
			t.Fatal(n)
		}
	}
	change(40)
	check([]int{0, 1})
}
