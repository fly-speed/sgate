package vpn

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestMeshBulkIsolation(t *testing.T) {
	nodes, _, dev := meshFixture(t, 2, false, "tcp")
	link := func(i int) *overlayLink {
		m := nodes[i].mesh
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.links[nodes[1-i].cfg.Mesh.ID]
	}
	var dial int
	await(t, "primary", func() bool {
		for i := range nodes {
			l := link(i)
			if l == nil || !l.bulkCapable || l.interactive.Load() == nil {
				return false
			}
			if l.dialEndpoint != "" {
				dial = i
			}
		}
		return true
	})
	m := nodes[dial].mesh
	n, _ := m.s.cfg.Mesh.member(nodes[1-dial].cfg.Mesh.ID)
	a, b := link(dial), link(1-dial)
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.watchInteractive(a, n, false, true) }()
	await(t, "bound", func() bool { return a.bulk.Load() != nil && b.bulk.Load() != nil })
	old := a.bulk.Load()
	for i := range nodes {
		p := ipPacket(nodes[i].cfg.gateway().String(), nodes[1-i].cfg.gateway().String(), 1280)
		p[6], p[7], p[9], p[32], p[33] = 0, 0, 6, 80, 16
		func() {
			primary := link(i).conn.(*recordConnection)
			primary.writeMu.Lock()
			defer primary.writeMu.Unlock()
			dev[i].out <- p
			receivePacket(t, dev[1-i], p)
		}()
	}
	// Block the bulk writer past the original six-second heartbeat
	// budget. Independent interactive delivery must continue in both directions.
	func() {
		old.writeMu.Lock()
		defer old.writeMu.Unlock()
		large := ipPacket(nodes[dial].cfg.gateway().String(), nodes[1-dial].cfg.gateway().String(), 1280)
		large[6], large[7], large[9], large[32], large[33] = 0, 0, 6, 80, 16
		a.bulkRecent.Store(0)
		dev[dial].out <- large
		await(t, "bulk write pending", func() bool { return a.bulkRecent.Load() > 0 && len(a.queue) == 0 })
		for range 7 {
			time.Sleep(time.Second)
			for i := range nodes {
				p := ipPacket(nodes[i].cfg.gateway().String(), nodes[1-i].cfg.gateway().String(), 84)
				p[6], p[7] = 0, 0
				dev[i].out <- p
				receivePacket(t, dev[1-i], p)
			}
		}
		old.finish(context.Canceled)
	}()
	await(t, "bulk rebound", func() bool { return a.bulk.Load() != nil && a.bulk.Load() != old && b.bulk.Load() != nil })
	if a != link(dial) || b != link(1-dial) {
		t.Fatal("primary replaced")
	}
}

type meshTimeoutReader struct {
	controlChannel
	calls int
}

func (r *meshTimeoutReader) SetReadDeadline(time.Time) error { return nil }
func (r *meshTimeoutReader) Read([]byte) (int, error)        { r.calls++; return 0, os.ErrDeadlineExceeded }

func TestMeshBulkGrace(t *testing.T) {
	r := new(meshTimeoutReader)
	l := new(overlayLink)
	g := meshControlGrace{controlChannel: r, link: l}
	g.begin(time.Now())
	g.Read(nil)
	if r.calls != 1 {
		t.Fatal("dead peer got extension")
	}
	l.sideProgress.Add(1)
	g.Read(nil)
	if r.calls != 3 {
		t.Fatal("live side channel ignored")
	}
	l.sideProgress.Add(1)
	g.Read(nil)
	if r.calls != 4 {
		t.Fatal("unbounded grace")
	}
}

func TestMeshBulkCostRebind(t *testing.T) {
	var q meshQuality
	a, b := new(recordConnection), new(recordConnection)
	now := time.Now()
	tick := func(c *recordConnection, n, d uint64, want int) {
		t.Helper()
		now = now.Add(5 * time.Second)
		loss, ok := q.bulkLoss(c, meshSample{at: now, sent: n, lost: d})
		if ok != (want >= 0) || ok && loss != want {
			t.Fatalf("loss=%d valid=%v want=%d", loss, ok, want)
		}
	}
	tick(a, 100, 1, -1)
	tick(a, 200, 3, 200)
	tick(b, 500, 40, -1)
	tick(b, 510, 41, -1)
	tick(b, 710, 42, 50)
	tick(nil, 0, 0, -1)
	tick(a, 900, 10, -1)
}
