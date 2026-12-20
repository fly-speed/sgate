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
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.watchInteractive(a, n, true, true) }()
	await(t, "authenticated spare", func() bool { return a.spare.Load() != nil && b.spare.Load() != nil })
	spare := a.spare.Load()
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
	large := ipPacket(nodes[dial].cfg.gateway().String(), nodes[1-dial].cfg.gateway().String(), 1280)
	large[6], large[7], large[9], large[32], large[33] = 0, 0, 6, 80, 16
	dev[dial].out <- large
	receivePacket(t, dev[1-dial], large)
	if a.activeBulk() != spare {
		t.Fatal("spare did not carry data")
	}
	await(t, "bulk rebound", func() bool { return a.bulk.Load() != nil && a.bulk.Load() != old && b.bulk.Load() != nil })
	if a != link(dial) || b != link(1-dial) || a.activeBulk() != spare {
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

func TestMeshBulkHeadroom(t *testing.T) {
	for _, c := range []struct {
		deep           bool
		loss, ms, rate int
		want           bool
	}{
		{false, 500, 200, 256, true}, {false, 499, 200, 512, false}, {true, 250, 200, 190, true},
		{true, 199, 200, 512, false}, {true, 900, 200, 64, false}, {false, 900, 50, 400, false},
		{true, 900, 500, 400, false},
	} {
		if meshBulkHeadroom(c.deep, c.loss, time.Duration(c.ms)*time.Millisecond, c.rate) != c.want {
			t.Fatal(c)
		}
	}
	q := meshQuality{bulkDeep: true, bulkSocket: new(recordConnection)}
	q.bulkLoss(new(recordConnection), meshSample{})
	if q.bulkDeep {
		t.Fatal("replacement inherited buffer state")
	}
}

func TestMeshBulkWriteBudget(t *testing.T) {
	r := new(recordConnection)
	if r.bulkWriteTimeout() != 2*time.Second {
		t.Fatal("default")
	}
	r.bulkLossy.Store(true)
	if r.bulkWriteTimeout() != 5*time.Second || new(recordConnection).bulkWriteTimeout() != 2*time.Second {
		t.Fatal("loss budget must be socket local")
	}
}

func TestMeshBulkProgress(t *testing.T) {
	var p meshBulkProgress
	s := meshSample{at: time.Now(), rtt: 200 * time.Millisecond}
	tick := func(ack, lost uint64, pending, want bool) {
		t.Helper()
		s.at = s.at.Add(500 * time.Millisecond)
		s.bytes += ack
		s.lost += lost
		if p.stalled(s, pending) != want {
			t.Fatalf("sample %+v pending %t want %t", s, pending, want)
		}
	}
	for range 6 {
		tick(0, 1, false, false)
	}
	for range 6 {
		tick(100, 1, true, false)
	}
	for range 5 {
		tick(0, 0, true, false)
	}
	tick(5, 0, true, false)
	tick(0, 1, true, false)
	tick(0, 1, true, false)
	tick(0, 1, true, true)
	tick(0, 0, false, false)
}

func TestMeshBulkSlow(t *testing.T) {
	var w meshBulkSlow
	s := meshSample{at: time.Now(), rtt: 170 * time.Millisecond}
	tick := func(kib, lost uint64, pending, want bool) {
		t.Helper()
		s.at = s.at.Add(3 * time.Second)
		s.bytes += kib * 3072
		s.sent += 300
		s.lost += lost
		if w.observe(s, pending) != want {
			t.Fatal(s, w)
		}
	}
	tick(128, 50, true, false)
	tick(128, 50, true, false)
	tick(128, 50, false, false)
	tick(128, 50, true, false)
	tick(128, 50, true, false)
	tick(128, 2, true, false)
	tick(128, 50, true, false)
	tick(800, 50, true, false)
	tick(128, 50, true, false)
	tick(128, 50, true, true)
}

func TestMeshBulkIdleChoice(t *testing.T) {
	a := meshSample{rtt: 230 * time.Millisecond, sent: 20}
	b := meshSample{rtt: 185 * time.Millisecond, sent: 20}
	if !preferIdleBulk(a, b, false) {
		t.Fatal("cold WAN")
	}
	b.rtt = 217 * time.Millisecond
	if preferIdleBulk(a, b, false) {
		t.Fatal("jitter")
	}
	a.bytes, a.sent, a.lost = 2<<20, 1000, 80
	if !preferIdleBulk(a, b, true) {
		t.Fatal("loss recovery")
	}
	b.rtt = 160 * time.Millisecond
	if preferIdleBulk(a, b, false) {
		t.Fatal("healthy active")
	}
	b.lost = 1
	if preferIdleBulk(a, b, true) {
		t.Fatal("impaired standby")
	}
}

func TestMeshBulkMoveStale(t *testing.T) {
	a := &recordConnection{ctx: context.Background()}
	b := &recordConnection{ctx: context.Background()}
	l := &overlayLink{bulkCapable: true, bulkStandby: true}
	l.bulk.Store(a)
	l.spare.Store(b)
	pkt := ipPacket("10.77.5.1", "10.77.2.1", 1200)
	pkt[9] = 6
	for _, m := range []*meshBulkMove{{a, b, time.Now().Add(-3 * time.Second), "old"}, {a, new(recordConnection), time.Now(), "rebind"}} {
		l.bulkMove.Store(m)
		if l.bulkWriter([][]byte{pkt}) != a || l.bulkMove.Load() != nil || l.bulkUsingSpare.Load() {
			t.Fatal("stale handoff")
		}
	}
}

func TestMeshBulkRecoveryBudget(t *testing.T) {
	prev := meshSample{at: time.Now()}
	s := meshSample{at: prev.at.Add(5 * time.Second), rtt: 180 * time.Millisecond, sent: 900, lost: 180, bytes: 1000 << 10}
	if n := meshBulkBudget(true, true, prev, s); n != 64<<10 {
		t.Fatal(n)
	}
	s.bytes = 5000 << 10
	if n := meshBulkBudget(true, true, prev, s); n != 192<<10 {
		t.Fatal(n)
	}
	var slow meshBulkSlow
	for i := 0; i < 3; i++ {
		if slow.observe(s, true) != (i == 2) {
			t.Fatal(i)
		}
		s.at = s.at.Add(3 * time.Second)
		s.sent += 800
		s.lost += 120
		s.bytes += 1050 << 10
	}
}

func TestMeshBulkSevereGuard(t *testing.T) {
	if meshPressureNeeded(false, 631, 1024) || meshPressureNeeded(true, 1200, 3500) || !meshPressureNeeded(false, 1450, 300) || !meshPressureNeeded(true, 750, 800) {
		t.Fatal("pressure threshold")
	}
	var w meshBulkSlow
	s := meshSample{at: time.Now(), rtt: 180 * time.Millisecond}
	for i := 0; i < 3; i++ {
		if w.observe(s, true) != (i == 2) {
			t.Fatal(i)
		}
		s.at = s.at.Add(3 * time.Second)
		s.sent += 600
		s.lost += 100
		s.bytes += 700 << 10
	}
	if w.cooldown() != 12*time.Second {
		t.Fatal("slow path")
	}
	s.bytes += 3 << 20
	if w.observe(s, true) || !w.proven || w.cooldown() != 30*time.Second {
		t.Fatal("recovery")
	}
}
