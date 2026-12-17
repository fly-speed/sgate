package vpn

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type meshReleaseDevice struct {
	*memoryDevice
	calls int
}

func (d *meshReleaseDevice) WritePackets(p [][]byte) (int, error) {
	d.calls++
	if len(p) > reliableBatchPackets {
		panic("oversized release")
	}
	return writeDevicePackets(d.memoryDevice, p)
}

func TestMeshHandover(t *testing.T) {
	for _, mode := range []string{"sole", "converge", "burst", "expired", "revoke", "replaced", "withdraw", "untrusted", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			nodes := []MeshMember{
				{ID: "a", IP: netip.MustParseAddr("10.77.0.1"), Pool: netip.MustParsePrefix("10.77.16.0/24")},
				{ID: "b", Relay: true}, {ID: "c", IP: netip.MustParseAddr("10.77.0.3"), Pool: netip.MustParsePrefix("10.77.18.0/24")}, {ID: "d", Relay: true}}
			dev := &meshReleaseDevice{memoryDevice: newMemoryDevice()}
			s := &Server{dev: dev, cfg: Config{MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}, routeWake: make(chan struct{}, 1)}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.routePaths = [][]string{{id, "a"}}
				l.routesAt = time.Now()
				return l
			}
			b, d := makeLink("b"), makeLink("d")
			m.links["b"] = b
			if mode == "sole" {
				b.quality.setDegraded(true)
				m.rebuildRoutesLocked()
				if r, ok := m.route("a"); !ok || r.next != "b" {
					t.Fatal("degraded sole relay withdrawn")
				}
				if r, ok := m.route("b"); !ok || r.link != b {
					t.Fatal("degraded sole link withdrawn")
				}
				return
			}
			m.links["d"] = d
			b.quality.outgoing.Cost = 120
			m.rebuildRoutesLocked()
			if r, ok := m.route("a"); !ok || r.next != "d" {
				t.Fatal("missing initial route")
			}
			p := smallPacket("10.77.0.1", "10.77.0.3")
			want := bytes.Clone(p)
			if mode == "untrusted" {
				nodes[1].Relay = false
			}
			n := 1
			if mode == "burst" {
				n = 77
			}
			if mode == "overflow" {
				n = meshHandoverLimit + 1
			}
			for i := 0; i < n; i++ {
				if mode == "burst" {
					p[28] = byte(i)
				}
				s.receiveMeshPacket(nodes[1], p, nil, b, true)
			}
			clear(p)
			if mode == "untrusted" {
				if len(m.pendingIP) > 0 || s.cfg.Stats.drops.Load() != 1 {
					t.Fatal("untrusted path queued")
				}
				return
			}
			if len(dev.in) != 0 || len(m.pendingIP) != min(n, meshHandoverLimit) || m.drainHandover(time.Now()).IsZero() {
				t.Fatal("early delivery or missed hold")
			}
			now := time.Now()
			switch mode {
			case "expired", "overflow":
				now = now.Add(time.Second)
			case "revoke":
				nodes[1].Relay = false
			case "replaced":
				m.links["b"] = makeLink("b")
			case "withdraw":
				b.routePaths = nil
			}
			m.links["b"].quality.outgoing.Cost = 30
			m.rebuildRoutesLocked()
			m.drainHandover(now)
			m.drainHandover(now.Add(time.Second))
			if mode == "burst" {
				// At 320 pps the two deadlines can cover 77 and 103 packets.
				count := len(dev.in)
				t.Logf("release writes=%d", dev.calls)
				if dev.calls != (n+reliableBatchPackets-1)/reliableBatchPackets {
					t.Fatal("unbatched release")
				}
				for i := 0; i < count; i++ {
					if got := <-dev.in; got[28] != byte(i) {
						t.Fatal("reordered release", i)
					}
				}
				accepted := 0
				for i := 0; i < 103; i++ {
					if m.takeDrain(d, "d", "a") {
						accepted++
					}
				}
				t.Logf("held=%d/77 drain=%d/103 drops=%d", count, accepted, s.cfg.Stats.drops.Load())
				if count != n || accepted != 103 || s.cfg.Stats.drops.Load() != 0 {
					t.Fatal("incomplete transition")
				}
				return
			}
			if mode == "converge" {
				// The former relay remains eligible only during a bounded drain.
				drain, ok := m.drains["a"]
				if !ok || !m.validDrainLocked("a", drain, time.Now()) || m.validDrainLocked("a", drain, drain.until) {
					t.Fatal("drain deadline")
				}
				m.rebuildRoutesLocked()
				if !m.drains["a"].until.Equal(drain.until) {
					t.Fatal("deadline extended")
				}
				if m.takeDrain(b, "d", "a") || m.takeDrain(d, "d", "other") {
					t.Fatal("wrong session or origin")
				}
				nodes[3].Relay = false
				if m.takeDrain(d, "d", "a") {
					t.Fatal("relay revoked")
				}
				nodes[3].Relay = true
				for i := 0; i < meshDrainLimit; i++ {
					if !m.takeDrain(d, "d", "a") {
						t.Fatal(i)
					}
				}
				if m.takeDrain(d, "d", "a") {
					t.Fatal("drain limit")
				}
				d.routePaths = nil
				if m.validDrainLocked("a", drain, time.Now()) {
					t.Fatal("withdrawn path")
				}
				d.routePaths = [][]string{{"d", "a"}}
				m.links["d"] = makeLink("d")
				if m.validDrainLocked("a", drain, time.Now()) {
					t.Fatal("replaced session")
				}
				if len(dev.in) != 1 || !bytes.Equal(<-dev.in, want) || s.cfg.Stats.drops.Load() != 0 {
					t.Fatal("missing or changed delivery")
				}
			} else if len(dev.in) != 0 || s.cfg.Stats.drops.Load() != uint64(n) {
				t.Fatal("stale or duplicate delivery")
			}
		})
	}
}

// Keep all four QUIC sessions alive and stagger route selection. Frames
// traverse the normal TUN, QUIC batch and relay paths before quarantine.
func TestMeshHandoverLiveQUIC(t *testing.T) {
	testMeshHandoverLiveQUIC(t, 0)
}

func TestMeshHandoverDelayedQUIC(t *testing.T) {
	testMeshHandoverLiveQUIC(t, 175*time.Millisecond)
}

func testMeshHandoverLiveQUIC(t *testing.T, skew time.Duration) {
	nodes, dev := meshDiamondFixture(t)
	id := func(i int) string { return nodes[i].cfg.Mesh.ID }
	await(t, "both relays advertise both endpoints", func() bool {
		for _, i := range []int{0, 2} {
			m := nodes[i].mesh
			m.mu.Lock()
			for _, j := range []int{1, 3} {
				l := m.links[id(j)]
				found := false
				if l != nil {
					for _, path := range l.routePaths {
						if len(path) == 2 && path[1] == id(2-i) {
							found = true
						}
					}
				}
				if !found {
					m.mu.Unlock()
					return false
				}
			}
			m.mu.Unlock()
		}
		return true
	})
	prefer := func(i, j int) {
		m := nodes[i].mesh
		m.mu.Lock()
		m.links[id(j)].quality.outgoing.Cost = 30
		m.links[id(4-j)].quality.outgoing.Cost = 100
		m.rebuildRoutesLocked()
		m.mu.Unlock()
		if r, ok := m.route(id(2 - i)); !ok || r.next != id(j) {
			t.Fatal("incorrect selected relay")
		}
	}
	// Replay a burst matching the 18 host packets lost per C route change
	// in the original four-node test. Exercise multiple QUIC datagrams and
	// verify every sequence and TTL without assuming datagram arrival order.
	const burst = 18
	sendBurst := func(src, dst int) [][]byte {
		want := make([][]byte, burst)
		for i := range want {
			p := smallPacket(nodes[src].cfg.gateway().String(), nodes[dst].cfg.gateway().String())
			p[28] = byte(i)
			want[i] = make([]byte, len(p))
			meshTransitPacket(want[i], p)
			dev[src].out <- p
		}
		return want
	}
	checkBurst := func(dst int, want [][]byte) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for range want {
			select {
			case actual := <-dev[dst].in:
				if len(actual) < 29 || int(actual[28]) >= len(want) || !bytes.Equal(actual, want[actual[28]]) {
					t.Fatal("invalid, duplicate or corrupted relay packet")
				}
				want[actual[28]] = nil
			case <-deadline:
				t.Fatal("incomplete relay burst")
			}
		}
	}
	prefer(0, 1)
	prefer(2, 1)
	for _, step := range [][2]int{{0, 3}, {2, 1}} {
		src, via := step[0], step[1]
		dst := 2 - src
		// Separate the two cost changes by more than the previous drain
		// window, as happens under production route hysteresis.
		m := nodes[dst].mesh
		m.mu.Lock()
		m.updateDrainsLocked(m.routes.Load(), time.Now().Add(time.Second))
		m.mu.Unlock()
		prefer(src, via)
		want := sendBurst(src, dst)
		stats := nodes[dst].cfg.Stats
		await(t, "early relay packet held", func() bool { return stats.meshHeld.Load() == burst })
		time.Sleep(skew)
		if len(dev[dst].in) != 0 {
			t.Fatal("released before reverse path convergence")
		}
		prefer(dst, via)
		checkBurst(dst, want)
		if stats.meshReleased.Load() != burst || stats.meshRejected.Load() != 0 {
			t.Fatal("handover failed")
		}
	}
	// Now switch only the receiver. The other node is still sending
	// via the original authenticated relay, which remains advertised.
	prefer(2, 3)
	time.Sleep(skew)
	checkBurst(2, sendBurst(0, 2))
	if nodes[2].cfg.Stats.meshDrained.Load() != burst {
		t.Fatal("old path packet not protected")
	}
	prefer(0, 3)
}

func TestMeshPartialHostWrite(t *testing.T) {
	d := &captureBatchDevice{memoryDevice: newMemoryDevice(), completed: 2, writeErr: io.ErrShortWrite}
	defer d.Close()
	s := &Server{dev: d, cfg: Config{Stats: new(Stats)}}
	group := [][]byte{{1}, {2}, {3}}
	s.deliverMeshHost(group)
	if len(d.batches) != 1 || s.cfg.Stats.drops.Load() != 1 {
		t.Fatal("replayed or miscounted prefix")
	}
	for _, b := range group {
		if b != nil {
			t.Fatal("retained borrowed payload")
		}
	}
}
