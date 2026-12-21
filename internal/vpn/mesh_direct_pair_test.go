package vpn

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestMeshPreferredDirectAndWithdrawal(t *testing.T) {
	t.Setenv("SGATE_MESH_DIRECT_PAIR", "a,c")
	if !meshPreferDirect("a", "c") || !meshPreferDirect("c", "a") || meshPreferDirect("b", "a") {
		t.Fatal("pair selection")
	}
	for _, pair := range [][2]string{{"a", "c"}, {"c", "a"}} {
		local, dst := pair[0], pair[1]
		s := &Server{cfg: Config{Mesh: &MeshConfig{ID: local, Members: []MeshMember{{ID: local}, {ID: "b", Relay: true}, {ID: dst}}}}}
		m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
		s.mesh = m
		add := func(id string) *overlayLink {
			a, b := net.Pipe()
			c := newRecordConnection(a)
			t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
			l := newOverlayTransportLink(c, c.control, &Stats{})
			l.routing, l.namedRouting = true, true
			l.preferDirect = meshPreferDirect(local, id)
			m.links[id] = l
			return l
		}
		via := add("b")
		direct := add(dst)
		direct.quality.outgoing.Degraded = true
		if err := m.receiveNamedTopology(via, []string{local, dst}); err != nil {
			t.Fatal(err)
		}
		check := func(next string) {
			t.Helper()
			m.rebuildRoutesLocked()
			r, ok := m.route(dst)
			if !ok || r.next != next {
				t.Fatalf("%s: want %s got %s", local, next, r.next)
			}
		}
		for range 10 {
			check(dst)
		}
		direct.preferDirect = false
		check("b")
		direct.preferDirect = true
		check(dst)
		direct.conn.CloseWithError(0, "down")
		check("b")
		add(dst).quality.peer.Degraded = true
		check(dst)
	}
}

func TestMeshProtectedLaneDeadlines(t *testing.T) {
	l := &overlayLink{preferDirect: true, bulkStandby: true}
	a := &recordConnection{ctx: context.Background()}
	l.bulk.Store(a)
	if l.laneWriteTimeout(a) != 8*time.Second {
		t.Fatal("unprotected last lane")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &recordConnection{ctx: ctx}
	l.spare.Store(b)
	if l.laneWriteTimeout(a) != 5*time.Second || l.laneWriteTimeout(b) != 5*time.Second {
		t.Fatal("dual lane timeout")
	}
	cancel()
	if l.laneWriteTimeout(a) != 8*time.Second {
		t.Fatal("dead backup")
	}
	r := new(meshTimeoutReader)
	g := meshControlGrace{controlChannel: r, link: l}
	d := time.Now()
	g.begin(d)
	if g.until.Sub(d) != 8*time.Second {
		t.Fatal("grace budget")
	}
	g.Read(nil)
	if r.calls != 1 {
		t.Fatal("silent peer granted grace")
	}
	l.sideProgress.Add(1)
	g.Read(nil)
	l.sideProgress.Add(1)
	g.Read(nil)
	if r.calls != 4 {
		t.Fatal("grace must be single use")
	}
}

func TestMeshFastBurstAdmission(t *testing.T) {
	l := &overlayLink{bulkExtra: 2*meshWANBurst - queueSize, preferDirect: true}
	r := new(recordConnection)
	l.bulk.Store(r)
	a := meshSample{at: time.Now(), bytes: 100}
	b := meshSample{at: a.at.Add(500 * time.Millisecond), bytes: a.bytes + 1<<20}
	if l.bulkLimit() != meshWANBurst || meshFastDelivery(b, a) || meshFastDelivery(b, b) {
		t.Fatal("unproven rate")
	}
	r.bulkFast.Store(meshFastDelivery(a, b))
	if l.bulkLimit() != 2*meshWANBurst {
		t.Fatal("missing burst headroom")
	}
	l.bulk.Store(nil)
	if l.bulkLimit() != 6*queueSize {
		t.Fatal("no socket")
	}
}
