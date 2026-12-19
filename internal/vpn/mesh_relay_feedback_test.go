package vpn

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A single C->D datagram can contain traffic both for D and for A via D.
// Re-selecting B for A must not silently lose both destinations.
func TestMeshRelayFeedback(t *testing.T) {
	for _, mode := range []string{"mixed", "carry-dual", "carry-dual-step", "carry-dual-step-expired", "carry-dual-step-withdraw", "carry-dual-step-first", "carry-dual-step-revoked", "carry-dual-step-generation", "carry-dual-stale", "carry-dual-generation", "carry-dual-revoked", "carry", "carry-split", "carry-conflict", "carry-changed", "carry-revoked", "carry-client", "carry-no-generation", "carry-forward", "dual", "dual-quiet", "dual-witness", "dual-witness-revoked", "dual-revoke", "dual-withdraw", "dual-changed", "dual-expired", "dual-late", "dual-staggered", "expired", "withdrawn", "replaced", "revoked", "late", "transit", "client", "cancelled", "changed"} {
		t.Run(mode, func(t *testing.T) {
			var nodes []MeshMember
			for i, id := range []string{"a", "b", "c", "d"} {
				ip := netip.AddrFrom4([4]byte{10, 77, byte(i + 1), 1})
				nodes = append(nodes, MeshMember{ID: id, IP: ip, Pool: netip.PrefixFrom(ip, 24).Masked(), Relay: id == "b" || id == "d"})
			}
			dual := strings.HasPrefix(mode, "dual") || strings.HasPrefix(mode, "carry-dual")
			nodes[0].Relay = true
			s := &Server{cfg: Config{Network: netip.MustParsePrefix("10.77.0.0/16"), MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.routePaths = [][]string{{id, "a"}}
				l.routesAt = time.Now()
				l.meshServer, l.meshNext = s, id
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.cwnd.Store(65536)
				l.allow = func(p []byte) bool { return s.meshOutboundAllowed(p, id, nil) }
				return l
			}
			b, d := makeLink("b"), makeLink("d")
			m.links["b"], m.links["d"] = b, d
			b.quality.outgoing.Cost = 120
			m.rebuildRoutesLocked()
			group := [][]byte{smallPacket("10.77.3.1", "10.77.4.1"), smallPacket("10.77.3.1", "10.77.1.1")}
			if !d.allow(group[0]) || !d.allow(group[1]) {
				t.Fatal("initial routes")
			}
			if mode == "transit" {
				group[1] = smallPacket("10.77.2.1", "10.77.1.1")
			}
			if mode == "client" {
				group[1] = smallPacket("10.77.3.1", "10.77.1.2")
			}
			h := &meshHistory{witness: mode == "dual-quiet", requests: make(chan meshGap, 1)}
			d.history = h
			capture := &smallCapture{connection: d.conn}
			d.conn = capture
			var sender meshSmallSender
			var generation uint64
			// One possible loss grouping at t=380s. Relabel A,B,C,D as
			// C,D,A,B respectively. All twelve packets must retain their
			// original sequence even when just one destination reroutes.
			if len(mode) >= 5 && mode[:5] == "carry" {
				nodes[2].Relay = true
				d.wideBatch = true
				b.trafficGeneration = 45
				generation = b.trafficGeneration
				transit := smallPacket("10.77.2.1", "10.77.4.1")
				if mode == "carry-client" {
					transit = smallPacket("10.77.2.2", "10.77.4.1")
				}
				if mode == "carry-forward" {
					transit = smallPacket("10.77.2.1", "10.77.1.1")
				}
				if mode == "carry-no-generation" {
					generation = 0
				}
				group = [][]byte{group[0], group[1], transit, transit}
				group = append(group, group...)
				group = append(group, group[:4]...)
			}
			packets := group
			src := testIngress(group, generation)
			if len(group) == 12 {
				for i := range src {
					if i%4 < 2 {
						src[i] = meshIngress{} // locally originated
					}
				}
			}
			if mode == "carry-split" {
				// An unrelated session is queued for the next datagram.
				packets = append(group, group[2])
				src = append(src, meshIngress{generation: 52, transit: true})
			}
			if mode == "carry-conflict" {
				src[11].generation = 52
			}
			if n, err := sender.sendBatch(d, packets, time.Now(), false, src); err != nil || n != len(group) {
				t.Fatal(n, err)
			}
			if mode == "carry-changed" || mode == "carry-dual-generation" {
				b.trafficGeneration++
			}
			if mode == "carry-revoked" || mode == "carry-dual-revoked" {
				nodes[2].Relay = false
			}
			if strings.HasPrefix(mode, "carry-dual-step") {
				// First retire the path to A. A separate publication later
				// moves D behind that very same B->A path.
				b.quality.outgoing.Cost = 30
				m.rebuildRoutesLocked()
				prior := m.drains["a"]
				if prior.link != d || m.retiringDirect["d"].direct != nil {
					t.Fatal("missing first transition")
				}
				h.cache[1].when = h.cache[1].when.Add(-30 * time.Millisecond)
				prior.at = prior.at.Add(-25 * time.Millisecond)
				if mode == "carry-dual-step-expired" {
					prior.at = prior.at.Add(-100 * time.Millisecond)
				}
				m.drains["a"] = prior
			}
			if dual {
				b.routePaths = append(b.routePaths, []string{"b", "a", "d"})
				d.quality.setDegraded(true)
			}
			b.quality.outgoing.Cost = 30
			m.rebuildRoutesLocked()
			if m.drains["a"].link != d || d.allow(group[1]) {
				t.Fatal("expected old path via D")
			}
			if dual && m.retiringDirect["d"].direct != d {
				t.Fatal("expected old direct D session")
			}
			now := time.Now().Add(100 * time.Millisecond)
			switch mode {
			case "carry-dual-step-revoked":
				nodes[0].Relay = false
			case "carry-dual-step-generation":
				b.trafficGeneration++
			case "dual-staggered", "carry-dual-stale":
				retired := m.retiringDirect["d"]
				retired.at = retired.at.Add(time.Millisecond)
				m.retiringDirect["d"] = retired
			case "expired", "dual-expired":
				now = now.Add(meshDrainTTL)
			case "withdrawn", "dual-withdraw":
				d.routePaths = nil
			case "replaced":
				m.links["d"] = makeLink("d")
			case "changed", "dual-changed":
				m.links["b"] = makeLink("b")
			case "revoked", "dual-revoke":
				nodes[3].Relay = false
			case "late", "dual-late":
				h.cache[1].when = now
			case "cancelled":
				d.conn.CloseWithError(0, "test")
			}
			m.rebuildRoutesLocked()
			if mode == "dual-quiet" || mode == "dual-witness" || mode == "dual-witness-revoked" {
				// No successor on the retired path. The last mixed frame was lost.
				stream := new(meshRepairTestStream)
				h.witness, h.reliable = true, stream
				if mode == "dual-quiet" {
					if len(d.probes) == 0 {
						t.Fatal("no switch notification")
					}
					for len(d.probes) > 0 {
						if <-d.probes != nil {
							t.Fatal("unexpected probe")
						}
						h.markTail(d, 1, now)
					}
					if d.meshQUIC.tailSent.Load() != 1 {
						t.Fatal("expected exactly one marker")
					}
				} else {
					d.meshQUIC.lastLoss.Store(now.Add(-90 * time.Millisecond).UnixNano())
				}
				idle := meshIdleRepair{tail: now.Add(-50 * time.Millisecond)}
				idle.wake(d, 1, idle.tail)
				if len(capture.frames) != 1 {
					t.Fatal("unsolicited old-path replay")
				}
				var window meshSmallWindow
				readMeshRepairRecords(&stream.buf, func([][]byte) { t.Fatal("unexpected data") }, func(n uint64) {
					if !window.tailGap(d, n, now) {
						t.Fatal("missing tail feedback")
					}
				})
				if len(d.probes) != 1 {
					t.Fatal("expected one request")
				}
				if mode == "dual-witness-revoked" {
					nodes[3].Relay = false
				}
				h.request(<-d.probes)
			} else {
				h.requests <- meshGap{1, 1}
			}
			switch mode {
			case "carry-dual-step-withdraw":
				b.routePaths = b.routePaths[:1]
			case "carry-dual-step-first":
				nodes[1].Relay = false
			}
			h.retry(d, now)
			want := 0
			if mode == "carry-dual-step" || mode == "carry-dual" || mode == "carry" || mode == "carry-split" || mode == "dual-quiet" || mode == "mixed" || mode == "dual" || mode == "dual-witness" {
				want = 1
			}
			if got := len(capture.frames) - 1; got != want {
				t.Fatalf("repairs=%d", got)
			}
			if want == 0 {
				// A cancelled writer exits before checking individual requests.
				if mode != "cancelled" && d.meshQUIC.deniedFeedback.Load() != 1 {
					t.Fatal("missing rejection")
				}
				return
			}
			if !bytes.Equal(capture.frames[0], capture.frames[1]) || d.meshQUIC.relayAdmissions.Load() != 1 {
				t.Fatal("changed sequence or body")
			}
			var rx meshSmallWindow
			for _, i := range []int{1, 0} {
				out, ok := rx.decode(capture.frames[i], 1280, nil, d.meshQUIC)
				if !ok || len(out) != len(group)*i {
					t.Fatal("duplicate or missing delivery", i, len(out))
				}
			}
		})
	}
}

func TestMeshReturnViaTwoRelays(t *testing.T) {
	for _, mode := range []string{"return", "revoke", "withdraw", "expired", "replace", "client", "prefix", "prefix-first", "prefix-revoke", "prefix-withdraw", "prefix-dual", "prefix-dual-stale", "prefix-dual-revoked", "prefix-dual-withdrawn", "prefix-dual-different", "prefix-client"} {
		t.Run(mode, func(t *testing.T) {
			var nodes []MeshMember
			for i, id := range []string{"a", "b", "c", "d"} {
				ip := netip.AddrFrom4([4]byte{10, 77, byte(i + 1), 1})
				nodes = append(nodes, MeshMember{ID: id, IP: ip, Pool: netip.PrefixFrom(ip, 24).Masked(), Relay: id == "a" || id == "b"})
			}
			s := &Server{cfg: Config{Network: netip.MustParsePrefix("10.77.0.0/16"), MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.routesAt = time.Now()
				l.meshServer, l.meshNext = s, id
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.cwnd.Store(65536)
				l.allow = func(p []byte) bool { return s.meshOutboundAllowed(p, id, nil) }
				return l
			}
			b, d := makeLink("b"), makeLink("d")
			b.routePaths = [][]string{{"b", "a"}, {"b", "a", "d"}}
			m.links["b"], m.links["d"] = b, d
			d.quality.setDegraded(true)
			m.rebuildRoutesLocked()
			if r, ok := m.route("d"); !ok || r.hops != 3 {
				t.Fatal("expected three hops", r.path)
			}
			h := &meshHistory{requests: make(chan meshGap, 1)}
			b.history = h
			capture := &smallCapture{connection: b.conn}
			b.conn = capture
			var sender meshSmallSender
			target := "10.77.4.1"
			if mode == "client" {
				target = "10.77.4.2"
			}
			group := [][]byte{smallPacket("10.77.3.1", target)}
			if strings.HasPrefix(mode, "prefix") {
				group = append(group, smallPacket("10.77.3.1", "10.77.1.1"))
				if mode == "prefix-first" {
					group[0], group[1] = group[1], group[0]
				}
				for _, p := range group {
					if !b.allow(p) {
						t.Fatal("original route invalid")
					}
				}
				if mode == "prefix-client" {
					group[1] = smallPacket("10.77.3.1", "10.77.1.2")
				}
			}
			if _, err := sender.send(b, group, time.Now()); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(mode, "prefix-dual") {
				nodes[3].Relay = true
				d.routePaths = [][]string{{"d", "a"}}
				b.quality.outgoing.Cost = 120
			}
			d.quality.setDegraded(false)
			m.rebuildRoutesLocked()
			if m.drains["d"].link != b {
				t.Fatal("missing drain")
			}
			now := time.Now().Add(80 * time.Millisecond)
			switch mode {
			case "prefix-dual", "prefix-dual-stale", "prefix-dual-revoked", "prefix-dual-withdrawn", "prefix-dual-different":
				if m.drains["a"].link != b {
					t.Fatal("missing prefix drain")
				}
				switch mode {
				case "prefix-dual-stale":
					delete(m.drains, "a")
				case "prefix-dual-revoked":
					nodes[3].Relay = false
				case "prefix-dual-withdrawn":
					d.routePaths = nil
				case "prefix-dual-different":
					drain := m.drains["a"]
					drain.at = drain.at.Add(time.Millisecond)
					m.drains["a"] = drain
				}
			case "prefix-withdraw":
				b.routePaths = b.routePaths[1:]
			case "prefix-revoke":
				nodes[0].Relay = false
			case "withdraw":
				b.routePaths = nil
			case "expired":
				now = now.Add(meshDrainTTL)
			case "replace":
				m.links["d"] = makeLink("d")
			case "revoke":
				nodes[0].Relay = false
			}
			h.requests <- meshGap{1, 1}
			h.retry(b, now)
			want := mode == "return" || mode == "prefix" || mode == "prefix-first" || mode == "prefix-dual"
			if (len(capture.frames) == 2) != want {
				t.Fatal("wrong decision", len(capture.frames))
			}
			if want {
				if !bytes.Equal(capture.frames[0], capture.frames[1]) {
					t.Fatal("altered repair")
				}
				var w meshSmallWindow
				for _, i := range []int{1, 0} {
					out, ok := w.decode(capture.frames[i], 1280, nil, b.meshQUIC)
					if !ok || len(out) != i*len(group) {
						t.Fatal("lost or duplicate delivery")
					}
				}
			}
		})
	}
}

func testIngress(group [][]byte, generation uint64) []meshIngress {
	sources := make([]meshIngress, len(group))
	for i := range sources {
		sources[i] = meshIngress{generation: generation, transit: true}
	}
	return sources
}

func TestMeshFrameIngress(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change int
		next   uint64
		first  uint64
	}{
		{"split", 12, 52, 45},
		{"mixed", 11, 52, 0},
		{"unknown", 11, 0, 0},
		{"unproven-suffix", 12, 0, 45},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.mtu.Store(1452)
			h := newMeshHistory(m)
			c := &meshCappedCapture{limit: meshSmallWide}
			l := &overlayLink{meshQUIC: m, history: h, conn: c, wideBatch: true, pathBatch: true}
			var sender meshSmallSender
			group := make([][]byte, 16)
			for i := range group {
				group[i] = smallPacket("10.77.2.1", "10.77.4.1")
			}
			src := testIngress(group, 45)
			src[0] = meshIngress{}
			for i := tc.change; i < len(src); i++ {
				src[i].generation = tc.next
			}
			for seq, want := range []uint64{tc.first, tc.next} {
				n, err := sender.sendBatch(l, group, time.Now(), true, src)
				if err != nil || n != 12-8*seq || h.cache[seq+1].ingressGeneration != want {
					t.Fatalf("frame %d size %d ingress %d, want %d, err %v", seq+1, n, h.cache[seq+1].ingressGeneration, want, err)
				}
				group, src = group[n:], src[n:]
			}
			if c.rejects != 1 {
				t.Fatal("MTU fallback not exercised")
			}
		})
	}
}
