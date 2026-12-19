package vpn

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"strings"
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
	for _, mode := range []string{"impairedDrain", "incomingPair", "incomingPairRepeat", "incomingPairRecheck", "incomingPairHealed", "incomingPairFull", "incomingPairDistant", "incomingPairStale", "publishedBeforeHold", "incomingBurst", "incomingStale", "incomingSingle", "incomingFull", "incomingRevoke", "incomingTimeout", "sole", "insert-relay", "two-exits", "tail", "tailLate", "tailSpent", "tailMissing", "tailWrong", "tailWithdraw", "converge", "lostSelected", "lostQueued", "lostWithdrawn", "burst", "lateUpdate", "delayedBurst", "expired", "revoke", "replaced", "withdraw", "untrusted", "reclaim", "overflow", "lateLoss", "lateRTT", "lateHealthy", "lateExpired", "lateWithdraw", "lateRevoke", "lateReplace", "lateMixed", "lateFull", "lateReserve", "lateReserveAtExpiry", "lateReserveRevoke"} {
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
			if mode == "impairedDrain" {
				d.quality.setDegraded(true)
				b.quality.outgoing.Cost = 30
				m.rebuildRoutesLocked()
				dr, ok := m.drains["a"]
				if !ok || dr.repairUntil.Sub(dr.at) != meshHandoverTTL || dr.left != meshDrainLimit {
					t.Fatal("missing bounded drain")
				}
				late := dr.until.Add(time.Millisecond)
				valid := func() bool { return m.validInboundDrainLocked("a", dr, late) }
				if !valid() || m.validDrainLocked("a", dr, late) || m.validInboundDrainLocked("a", dr, dr.repairUntil) {
					t.Fatal("wrong late eligibility")
				}
				dr.left = 0
				if valid() {
					t.Fatal("slot budget extended")
				}
				dr.left = 1
				b.routePaths = nil
				if valid() {
					t.Fatal("replacement withdrawn")
				}
				b.routePaths = [][]string{{"b", "a"}}
				nodes[1].Relay = false
				if valid() {
					t.Fatal("replacement revoked")
				}
				nodes[1].Relay = true
				nodes[3].Relay = false
				if valid() {
					t.Fatal("former relay revoked")
				}
				nodes[3].Relay = true
				if !valid() {
					t.Fatal("fixture invalid")
				}
				m.links["b"] = makeLink("b")
				if valid() {
					t.Fatal("new replacement session")
				}
				m.links["b"] = b
				d.routePaths = nil
				if valid() {
					t.Fatal("old path withdrawn")
				}
				return
			}
			if mode == "publishedBeforeHold" {
				// Keep one unrelated deadline armed and simulate the watcher
				// already having consumed the route update before admission.
				if !m.holdIP(b, "b", "a", p) {
					t.Fatal("first hold")
				}
				select {
				case <-m.routeWake:
				default:
					t.Fatal("initial wake missing")
				}
				if m.drainHandover(time.Now()).IsZero() {
					t.Fatal("no pending deadline")
				}
				due := m.pendingReap
				if !m.holdIP(d, "d", "a", p) {
					t.Fatal("raced hold")
				}
				if !m.pendingReap.Equal(due) {
					t.Fatal("postponed expiry")
				}
				select {
				case <-m.routeWake:
				default:
					t.Fatal("missed route publication")
				}
				m.drainHandover(time.Now())
				if len(dev.in) != 1 || !bytes.Equal(<-dev.in, p) || len(m.pendingIP) != 1 || m.pendingIP[0].link != b {
					t.Fatal("wrong delivery")
				}
				return
			}
			if strings.HasPrefix(mode, "incoming") {
				nodes[0].Relay = true
				d.routePaths = append(d.routePaths, []string{"d", "a", "b"})
				b.meshQUIC = new(meshQUICMetrics)
				b.probes = make(chan []byte, 1)
				if mode == "incomingFull" {
					b.probes <- nil
				}
				var window meshSmallWindow
				last := uint64(30)
				if mode == "incomingSingle" || strings.HasPrefix(mode, "incomingPair") {
					last = 9
				}
				window.requestGap(b, 9, last)
				if last == 9 && mode != "incomingSingle" {
					if mode != "incomingPairFull" {
						<-b.probes
					}
					seq := uint64(12)
					switch mode {
					case "incomingPairRepeat":
						seq = 9
					case "incomingPairDistant":
						seq = 19
					case "incomingPairHealed":
						window.accept(9)
					case "incomingPairStale":
						window.singleAt = window.singleAt.Add(-time.Second)
					}
					window.queueGap(b, seq, seq, mode == "incomingPairRecheck")
					if b.meshQUIC.burstDeadline.Load() != 0 {
						t.Fatal("isolated gap changed route selection")
					}
				}
				if mode == "incomingStale" {
					b.meshQUIC.burstDeadline.Store(int64(time.Since(meshEpoch) - time.Second))
				}
				nodes[1].IP = netip.MustParseAddr("10.77.0.2")
				nodes[1].Pool = netip.MustParsePrefix("10.77.17.0/24")
				m.rebuildRoutesLocked()
				if r, ok := m.route("b"); !ok || r.link != b {
					t.Fatal("expected direct route")
				}
				p = smallPacket("10.77.0.2", "10.77.0.3")
				protected := mode == "incomingPair" || mode == "incomingBurst" || mode == "incomingRevoke" || mode == "incomingTimeout"
				n := 1
				if protected {
					n = 276
				}
				dev.in = make(chan []byte, n)
				for i := 0; i < n; i++ {
					p[28], p[29] = byte(i>>8), byte(i)
					s.receiveMeshPacket(nodes[3], p, nil, d, true)
				}
				if len(dev.in) != 0 || len(m.pendingIP) != n {
					t.Fatalf("held=%d/%d delivered=%d", len(m.pendingIP), n, len(dev.in))
				}
				if protected {
					next := m.drainHandover(time.Now())
					if !next.Equal(m.pendingReap.Add(32*time.Millisecond)) || len(dev.in) != 0 {
						t.Fatal("burst cleanup deadline", next)
					}
				}
				// Replay the observed queue size. Packet ages are synthetic,
				// not recoverable from ten-second snapshots.
				for i := range m.pendingIP {
					age := 440 * time.Millisecond
					if i < 78 {
						age = 1100 * time.Millisecond
					}
					if mode == "incomingTimeout" {
						age = 1400 * time.Millisecond
					}
					v := &m.pendingIP[i]
					if (v.extension > 0) != protected {
						t.Fatal("incorrect protection", mode)
					}
					v.until = v.until.Add(-age)
				}
				b.quality.setDegraded(true)
				m.rebuildRoutesLocked()
				if r, ok := m.route("b"); !ok || r.link != d || r.hops != 3 {
					t.Fatal("detour", r.path)
				}
				if mode == "incomingRevoke" {
					nodes[3].Relay = false
				}
				m.drainHandover(time.Now())
				want := 0
				if mode == "incomingBurst" || mode == "incomingPair" {
					want = n
				}
				t.Log("held", n, "released", len(dev.in), "expired", s.cfg.Stats.meshExpired.Load())
				if len(dev.in) != want || len(m.pendingIP) != 0 || s.cfg.Stats.meshRejected.Load() != uint64(n-want) {
					t.Fatal("bad release")
				}
				for i := 0; i < want; i++ {
					q := <-dev.in
					if int(q[28])*256+int(q[29]) != i {
						t.Fatal("incorrect order", i)
					}
				}
				return
			}
			if strings.HasPrefix(mode, "late") && mode != "lateUpdate" {
				testSlowHandover(t, mode, s, b, d, dev, nodes, p, makeLink)
				return
			}
			if mode == "insert-relay" {
				// C→D→A becomes C→B→D→A. The session to D is still alive,
				// but late packets on it will never win the new reverse path.
				b.routePaths = [][]string{{"b", "d"}, {"b", "d", "a"}}
				d.quality.setDegraded(true)
				b.quality.outgoing.Cost = 30
				m.rebuildRoutesLocked()
				if r, ok := m.route("a"); !ok || r.link != b || r.hops != 3 {
					t.Fatalf("bad detour %v", r.path)
				}
				for i := 0; i < 32; i++ {
					p[28] = byte(i)
					s.receiveMeshPacket(nodes[3], p, nil, d, true)
					if len(dev.in) != 1 || !bytes.Equal(<-dev.in, p) {
						t.Fatalf("late packet %d not released", i)
					}
				}
				if len(m.pendingIP) != 0 || s.cfg.Stats.meshDrained.Load() != 32 {
					t.Fatal("bad drain count")
				}
				nodes[1].Relay = false
				if m.takeDrain(d, "d", "a") {
					t.Fatal("replacement relay revoked")
				}
				nodes[1].Relay = true
				paths := b.routePaths
				b.routePaths = paths[:1]
				if m.takeDrain(d, "d", "a") {
					t.Fatal("new path withdrawn")
				}
				b.routePaths = paths
				d.routePaths = nil
				if m.takeDrain(d, "d", "a") {
					t.Fatal("old route withdrawn")
				}
				return
			}
			if mode == "two-exits" {
				// Replay C's next-hop snapshots. Costs force the recorded
				// order, not an invented packet-level public loss trace.
				nodes[0].Relay = true
				d.routePaths = append(d.routePaths, []string{"d", "a", "b"})
				prev := d
				total := 0
				for _, step := range []struct {
					second int
					detour bool
					via    *overlayLink
					late   int
				}{
					{480, true, d, 0}, {500, false, b, 32}, {510, false, d, 45}, {530, false, b, 34}, {550, false, d, 18},
				} {
					b.quality.setDegraded(step.detour)
					b.quality.outgoing.Cost = 120
					if step.via == b {
						b.quality.outgoing.Cost = 30
					}
					m.rebuildRoutesLocked()
					if r, ok := m.route("b"); !ok || (r.link == d) != step.detour || step.detour && r.hops != 3 {
						t.Fatalf("%d bad B path %v", step.second, r.path)
					}
					if r, ok := m.route("a"); !ok || r.link != step.via || r.hops != 2 {
						t.Fatalf("%d bad A path %v", step.second, r.path)
					}
					peer := nodes[1]
					if prev == d {
						peer = nodes[3]
					}
					for i := 0; i < step.late; i++ {
						p[28] = byte(total)
						s.receiveMeshPacket(peer, p, nil, prev, true)
						if len(dev.in) != 1 || !bytes.Equal(<-dev.in, p) {
							t.Fatalf("%d failed old path packet %d", step.second, i)
						}
						total++
					}
					prev = step.via
				}
				if total != 129 || s.cfg.Stats.meshDrained.Load() != 129 || s.cfg.Stats.drops.Load() != 0 {
					t.Fatal("incorrect old path accounting")
				}
				return
			}

			want := bytes.Clone(p)
			if mode == "untrusted" {
				nodes[1].Relay = false
			}
			n := 1
			if mode == "burst" || mode == "lateUpdate" || mode == "delayedBurst" {
				n = 77
				if mode == "delayedBurst" {
					n = 127
				}
			}
			if mode == "overflow" || mode == "reclaim" {
				n = meshHandoverLimit + 1
			}
			for i := 0; i < n; i++ {
				if mode == "burst" || mode == "lateUpdate" || mode == "delayedBurst" {
					p[28] = byte(i)
				}
				if mode == "reclaim" {
					p[28] = byte(i)
					if i == meshHandoverLimit {
						for j := range 2 {
							m.pendingIP[j].until = time.Now().Add(-time.Millisecond)
							m.pendingReap = m.pendingIP[0].until
						}
					}
				}
				s.receiveMeshPacket(nodes[1], p, nil, b, true)
			}
			if mode == "reclaim" {
				stats := s.cfg.Stats
				if len(m.pendingIP) != meshHandoverLimit-1 || stats.meshFull.Load() != 0 ||
					stats.meshExpired.Load() != 2 || stats.meshRejected.Load() != 2 || stats.drops.Load() != 2 {
					t.Fatal("expired prefix prevented admission or counted twice")
				}
				for j, pkt := range m.pendingIP {
					if pkt.data[28] != byte(j+2) {
						t.Fatal("reordered handover")
					}
				}
				m.drainHandover(time.Now().Add(time.Second))
				if stats.meshExpired.Load() != uint64(n) || len(dev.in) != 0 {
					t.Fatal("expiry accounting")
				}
				return
			}
			if mode == "lostSelected" || mode == "lostQueued" || mode == "lostWithdrawn" {
				// The selected session can close before its watcher rebuilds routes.
				d.conn.CloseWithError(0, "old path failed")
				if _, ok := m.route("a"); ok {
					t.Fatal("old route still live")
				}
				if mode == "lostWithdrawn" {
					b.routePaths = nil
				}
				if mode != "lostQueued" {
					s.receiveMeshPacket(nodes[1], p, nil, b, true)
				}
				m.drainHandover(time.Now())
				if len(dev.in) != 0 {
					t.Fatal("delivered without reverse route")
				}
				m.rebuildRoutesLocked()
				m.drainHandover(time.Now())
				m.drainHandover(time.Now().Add(time.Second))
				if mode == "lostWithdrawn" {
					if len(dev.in) != 0 || s.cfg.Stats.drops.Load() != 2 {
						t.Fatal("withdrawn path retained")
					}
					return
				}
				wantCount := 2
				if mode == "lostQueued" {
					wantCount = 1
				}
				if len(dev.in) != wantCount || s.cfg.Stats.drops.Load() != 0 {
					t.Fatalf("delivered %d of %d", len(dev.in), wantCount)
				}
				for range wantCount {
					if !bytes.Equal(<-dev.in, want) {
						t.Fatal("changed packet")
					}
				}
				return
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
			case "lateUpdate":
				now = now.Add(550 * time.Millisecond)
			case "delayedBurst":
				now = now.Add(375 * time.Millisecond)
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
			stats := s.cfg.Stats
			switch mode {
			case "overflow":
				if stats.meshFull.Load() != 1 || stats.meshExpired.Load() != meshHandoverLimit {
					t.Fatal("overflow attribution")
				}
			case "expired":
				if stats.meshExpired.Load() != 1 {
					t.Fatal("expiry attribution")
				}
			case "replaced":
				if stats.meshInvalidated.Load() != 1 {
					t.Fatal("session attribution")
				}
			}
			if mode == "burst" || mode == "lateUpdate" || mode == "delayedBurst" {
				// Exercise both the original burst and delayed convergence.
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
				t.Logf("held=%d/%d drain=%d/103 drops=%d", count, n, accepted, s.cfg.Stats.drops.Load())
				if count != n || accepted != 103 || s.cfg.Stats.drops.Load() != 0 {
					t.Fatal("incomplete transition")
				}
				return
			}
			if strings.HasPrefix(mode, "tail") {
				before := m.drains["a"]
				if mode == "tailLate" {
					before.until = time.Now()
					m.drains["a"] = before
				}
				if mode == "tailSpent" {
					before.left = 0
					m.drains["a"] = before
				}
				tails, adj := []string{"a"}, []string{"a"}
				if mode == "tailMissing" {
					adj = nil
				}
				if mode == "tailWrong" {
					tails = []string{"b"}
				}
				if err := m.receiveRouteUpdate(d, tails, nil, nil, nil, adj); err != nil {
					t.Fatal(err)
				}
				if mode == "tailMissing" || mode == "tailWrong" || mode == "tailLate" || mode == "tailSpent" {
					if m.takeDrain(d, "d", "a") {
						t.Fatal("accepted unconfirmed source")
					}
					return
				}
				drain, ok := m.drains["a"]
				if !ok || drain.until != before.until || drain.left != before.left || m.validDrainLocked("a", drain, time.Now()) || m.validInboundDrainLocked("a", drain, drain.tailUntil) {
					t.Fatal("tail changed deadline, budget or forwarding authorization")
				}
				if mode == "tailWithdraw" {
					if err := m.receiveWeightedRoutes(d, nil, nil, nil, adj); err != nil {
						t.Fatal(err)
					}
					if err := m.receiveRouteUpdate(d, tails, nil, nil, nil, adj); err != nil {
						t.Fatal(err)
					}
					if m.takeDrain(d, "d", "a") {
						t.Fatal("resurrected withdrawn tail")
					}
					return
				}
				if r, ok := m.route("a"); !ok || r.link != b {
					t.Fatal("tail changed route")
				}
				s.receiveMeshPacket(nodes[3], want, nil, d, true)
				if len(dev.in) != 2 || m.drains["a"].left != before.left-1 {
					t.Fatal("missing inbound tail")
				}
				if !m.validInboundDrainLocked("a", drain, drain.until) || drain.tailUntil.Sub(drain.at) != meshDrainTTL*3/2 {
					t.Fatal("missing absolute inbound deadline")
				}
				for i := 1; i < meshDrainLimit*3/2; i++ {
					if i == meshDrainLimit+1 {
						if err := m.receiveRouteUpdate(d, tails, nil, nil, nil, adj); err != nil {
							t.Fatal(err)
						}
						if m.drains["a"].tailUntil != drain.tailUntil {
							t.Fatal("deadline slid")
						}
					}
					if !m.takeDrain(d, "d", "a") {
						t.Fatal("insufficient tail allowance", i)
					}
				}
				if m.takeDrain(d, "d", "a") {
					t.Fatal("unbounded tail")
				}
				m.drains["a"] = drain
				nodes[1].Relay = false
				if m.takeDrain(d, "d", "a") {
					t.Fatal("replacement revoked")
				}
				nodes[1].Relay = true
				nodes[3].Relay = false
				if m.takeDrain(d, "d", "a") {
					t.Fatal("previous relay revoked")
				}
				nodes[3].Relay = true
				m.links["d"] = makeLink("d")
				if m.takeDrain(d, "d", "a") {
					t.Fatal("superseded session")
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

// Model 35 queued datagrams. The first 18 are 780 ms old on convergence,
// the remaining 17 are 580 ms old. The real trace supplies the counts,
// not the packet ages. No time.Sleep or real network in this regression.
func testSlowHandover(t *testing.T, mode string, s *Server, b, d *overlayLink, dev *meshReleaseDevice, nodes []MeshMember, p []byte, makeLink func(string) *overlayLink) {
	m := s.mesh
	q := new(meshQUICMetrics)
	d.meshQUIC = q
	loss := time.Now().Add(-time.Millisecond)
	if mode == "lateRTT" {
		b.meshQUIC = q
		d.meshQUIC = nil
		q.rtt.Store(72000)
		q.latestRTT.Store(170000)
	} else {
		if mode == "lateHealthy" {
			loss = loss.Add(-time.Second)
		}
		q.lastLoss.Store(loss.UnixNano())
		q.previousLoss.Store(loss.Add(-20 * time.Millisecond).UnixNano())
	}
	send := func(i int) {
		p[28] = byte(i)
		s.receiveMeshPacket(nodes[1], p, nil, b, true)
	}
	send(0)
	if strings.HasPrefix(mode, "lateReserve") {
		dev.in = make(chan []byte, meshExtendedLimit+1)
		// Simulate a sustained 320 pps flow plus a final 12-packet burst. The first 120 packets
		// saw burst loss. Later admissions have the normal TTL.
		for i := 1; i < meshExtendedLimit; i++ {
			if i == 120 {
				q.previousLoss.Store(0)
			}
			send(i)
		}
		if len(m.pendingIP) != meshExtendedLimit {
			t.Fatal("reserve capacity", len(m.pendingIP))
		}
		send(meshExtendedLimit)
		if len(m.pendingIP) != meshExtendedLimit || s.cfg.Stats.meshFull.Load() != 1 {
			t.Fatal("overflow")
		}
		converged := time.Now()
		for i := range m.pendingIP {
			age := time.Duration(max(307-i, 0)) * time.Second / 320
			until := converged.Add(meshHandoverTTL - age)
			if m.pendingIP[i].extension > 0 {
				until = until.Add(meshDrainTTL)
			}
			m.pendingIP[i].until = until
		}
		b.quality.outgoing.Cost = 30
		want := meshExtendedLimit
		if mode == "lateReserveRevoke" {
			nodes[1].Relay = false
			want = 0
		}
		m.rebuildRoutesLocked()
		// The oldest record has only 625 microseconds left. Model its
		// exact expiry without relying on race detector or host scheduling.
		delivery := converged
		if mode == "lateReserveAtExpiry" {
			delivery = m.pendingIP[0].until
			want--
		}
		m.drainHandoverAt(converged, func() time.Time { return delivery })
		m.drainHandover(converged.Add(time.Second))
		if len(dev.in) != want || len(m.pendingIP) != 0 || int(s.cfg.Stats.drops.Load()) != meshExtendedLimit+1-want {
			t.Fatal("release", len(dev.in), s.cfg.Stats.drops.Load())
		}
		for i := 0; i < want; i++ {
			if (<-dev.in)[28] != byte(i+meshExtendedLimit-want) {
				t.Fatal("order", i)
			}
		}
		return
	}
	if mode == "lateMixed" || mode == "lateFull" {
		<-m.routeWake
		q.previousLoss.Store(0)
		send(1)
		if len(m.routeWake) == 0 || len(m.pendingIP) != 2 || m.pendingIP[0].extension == 0 || m.pendingIP[1].extension > 0 {
			t.Fatal("missing earlier deadline")
		}
		if next := m.drainHandover(time.Now()); !next.Equal(m.pendingIP[1].until.Add(8 * time.Millisecond)) {
			t.Fatal("wrong next timer", next)
		}
		if mode == "lateMixed" {
			<-m.routeWake
			for i := 2; i < 20; i++ {
				if i%2 == 0 {
					q.previousLoss.Store(loss.Add(-20 * time.Millisecond).UnixNano())
				} else {
					q.previousLoss.Store(0)
				}
				send(i)
			}
			if len(m.routeWake) != 0 || !m.pendingReap.Equal(m.pendingIP[1].until) {
				t.Fatal("later arrivals rearmed earliest deadline")
			}
		}
		if mode == "lateFull" {
			for i := 2; i < meshHandoverLimit; i++ {
				send(i)
			}
			m.pendingIP[0].until = time.Now().Add(200 * time.Millisecond)
			m.pendingIP[1].until = time.Now().Add(-time.Millisecond)
			m.pendingReap = m.pendingIP[1].until
			send(meshHandoverLimit)
			if len(m.pendingIP) != meshHandoverLimit || m.pendingIP[0].data[28] != 0 || m.pendingIP[1].data[28] != 2 || s.cfg.Stats.meshExpired.Load() != 1 || s.cfg.Stats.meshFull.Load() != 0 {
				t.Fatal("mixed expiry reclamation")
			}
		}
		return
	}
	for i := 1; i < 35; i++ {
		send(i)
	}
	if len(m.pendingIP) != 35 {
		t.Fatal("missing pending")
	}
	for i := 0; i < 18; i++ {
		m.pendingIP[i].until = m.pendingIP[i].until.Add(-200 * time.Millisecond)
	}
	now := time.Now().Add(580 * time.Millisecond)
	b.quality.outgoing.Cost = 30
	switch mode {
	case "lateWithdraw":
		b.routePaths = nil
	case "lateRevoke":
		nodes[1].Relay = false
	case "lateReplace":
		m.links["b"] = makeLink("b")
	case "lateExpired":
		now = now.Add(time.Second)
	}
	m.rebuildRoutesLocked()
	m.drainHandover(now)
	m.drainHandover(now.Add(time.Second))
	stats := s.cfg.Stats.Snapshot()
	want, late := 0, 0
	switch mode {
	case "lateLoss", "lateRTT":
		want, late = 35, 18
	case "lateHealthy":
		want = 17
	}
	if len(dev.in) != want || int(stats.MeshLateMatch) != late || int(stats.MeshReleased) != want || int(stats.Drops) != 35-want || len(m.pendingIP) != 0 {
		t.Fatalf("got %d late=%d released=%d drops=%d", len(dev.in), stats.MeshLateMatch, stats.MeshReleased, stats.Drops)
	}
	for i := 35 - want; i < 35; i++ {
		if pkt := <-dev.in; pkt[28] != byte(i) {
			t.Fatal("reordered")
		}
	}
}

func TestMeshTailAnnouncement(t *testing.T) {
	now := time.Now()
	nodes := []MeshMember{{ID: "a", Relay: true}, {ID: "b", Relay: true}, {ID: "c"}, {ID: "d", Relay: true}}
	s := &Server{cfg: Config{Mesh: &MeshConfig{ID: "a", Members: nodes}, Stats: &Stats{}}}
	makeLink := func() *overlayLink {
		a, b := net.Pipe()
		c := newRecordConnection(a)
		t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
		l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
		l.multiHop, l.routing = true, true
		return l
	}
	to, old := makeLink(), makeLink()
	m := &meshNetwork{s: s, links: map[string]*overlayLink{"b": to, "c": old}, retiringDirect: map[string]meshRetiredLink{"c": {direct: old, selected: to, path: []string{"b", "d", "c"}, at: now}}}
	s.mesh = m
	if v := m.retiringSourcesLocked(to, now); len(v) != 1 || v[0] != "c" {
		t.Fatal("missing tail notice", v)
	}
	if len(m.retiringSourcesLocked(old, now))+len(m.retiringSourcesLocked(to, now.Add(meshDrainTTL))) != 0 {
		t.Fatal("wrong session or deadline")
	}
	for _, bad := range [][]string{{""}, {"c", "c"}, make([]string, 64)} {
		if err := m.receiveRouteUpdate(to, bad, nil, nil, nil); err == nil {
			t.Fatal("accepted malformed notice")
		}
	}
	nodes[0].Relay = false
	if len(m.retiringSourcesLocked(to, now)) != 0 {
		t.Fatal("non-relay notice")
	}
	nodes[0].Relay = true
	m.links["c"] = makeLink()
	if len(m.retiringSourcesLocked(to, now)) != 0 {
		t.Fatal("replaced direct link")
	}
}
