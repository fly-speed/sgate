package vpn

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestMeshStartupBounded(t *testing.T) {
	a, b := netip.MustParseAddr("10.77.1.1"), netip.MustParseAddr("10.77.5.1")
	n := MeshMember{ID: "b", IP: b}
	cfg := Config{Mesh: &MeshConfig{ID: "a", Members: []MeshMember{{ID: "a", IP: a}, n}}, Stats: new(Stats)}
	m := &meshNetwork{s: &Server{cfg: cfg}, routeWake: make(chan struct{}, 1)}
	p := ipPacket(a.String(), b.String(), 40)
	p[6], p[7], p[9], p[32], p[33] = 0, 0, 6, 80, 2
	if !m.send(b, p) {
		t.Fatal("SYN not held")
	}
	p[33] = 16
	if m.send(b, p) || m.startup.entries[0].packet[33] != 2 {
		t.Fatal("TCP data or aliased buffer")
	}
	p[9], p[20], p[21] = 1, 8, 0
	if meshStartRequest(p, b, a) {
		t.Fatal("wrong source")
	}
	for range 15 {
		if !m.send(b, p) {
			t.Fatal("echo not held")
		}
	}
	if m.send(b, p) || m.drainStart(time.Now()).IsZero() {
		t.Fatal("queue limit")
	}
	if !m.drainStart(time.Now().Add(2*time.Second)).IsZero() || cfg.Stats.drops.Load() != 16 {
		t.Fatal("expiry")
	}
}

func TestMeshStartupReserve(t *testing.T) {
	l := &overlayLink{wire: "tcp", ctx: context.Background(), meshServer: &Server{}, stats: new(Stats), queue: make(chan *overlayPacket, queueSize+meshSmallReserve)}
	defer func() {
		for len(l.queue) > 0 {
			overlayPackets.Put(<-l.queue)
		}
	}()
	bulk := ipPacket("10.77.1.1", "10.77.5.1", 1200)
	for range queueSize + 4 {
		l.send(bulk)
	}
	if len(l.queue) != queueSize || l.stats.drops.Load() != 4 {
		t.Fatal("bulk exceeded original budget")
	}
	l.send(bulk[:84])
	if len(l.queue) != queueSize+1 {
		t.Fatal("small reply dropped")
	}
}
func TestMeshStartupTransientRise(t *testing.T) {
	now := time.Now()
	q := meshQuality{fastUntil: now.Add(time.Minute)}
	q.outgoing.Cost = 180
	for _, score := range []int{210, 220, 590} {
		q.observe(score, now)
	}
	if q.outgoing.Cost != 210 {
		t.Fatal("transient spike changed the path", q.outgoing.Cost)
	}
	now = now.Add(time.Minute)
	for range 3 {
		q.observe(450, now)
	}
	if q.outgoing.Cost != 450 {
		t.Fatal("ignored sustained congestion")
	}
}

func TestMeshStartupBurstExpiry(t *testing.T) {
	var q meshQuality
	now := time.Now()
	v := MeshQualitySnapshot{RTTMS: 200}
	q.tcpStartupScore(v, 180, 2048, now)
	if q.tcpStartupScore(v, 400, 100, now.Add(15*time.Second)) != 200 || q.tcpStartupScore(v, 400, 100, now.Add(31*time.Second)) != 400 {
		t.Fatal("burst protection did not expire")
	}
	q.tcpStartupScore(v, 180, 2048, now)
	v.RTTMS = 600
	if q.tcpStartupScore(v, 700, 20, now) != 700 {
		t.Fatal("hid a stalled link")
	}
}
