package vpn

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The feedback for the last direct batches may arrive after the sender
// has already converged on a detour. Reuse only the original session.
func TestMeshDetourFeedback(t *testing.T) {
	for _, mode := range []string{"proof", "proof-late", "proof-stale", "proof-retry", "forward-proof", "forward-proof-revoked", "repair", "forward", "forward-batch", "forward-replaced", "forward-expired", "forward-revoked", "forward-disconnected", "forward-no-proof", "forward-client", "expired", "replaced", "withdrawn", "changed", "client", "transit", "wrong-target", "mixed", "cancelled", "after-switch"} {
		t.Run(mode, func(t *testing.T) {
			forward := len(mode) >= 7 && mode[:7] == "forward"
			nodes := []MeshMember{
				{ID: "d", IP: netip.MustParseAddr("10.77.4.1"), Pool: netip.MustParsePrefix("10.77.4.0/24")},
				{ID: "a", Relay: forward, IP: netip.MustParseAddr("10.77.1.1"), Pool: netip.MustParsePrefix("10.77.1.0/24")},
				{ID: "b", Relay: true, IP: netip.MustParseAddr("10.77.2.1"), Pool: netip.MustParsePrefix("10.77.2.0/24")},
				{ID: "c", IP: netip.MustParseAddr("10.77.3.1"), Pool: netip.MustParsePrefix("10.77.3.0/24")},
			}
			s := &Server{cfg: Config{Network: netip.MustParsePrefix("10.77.0.0/16"), MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "a", Members: nodes}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}}
			s.mesh = m
			makeLink := func(id string) *overlayLink {
				a, b := net.Pipe()
				c := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); c.CloseWithError(0, "test") })
				l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
				l.routing, l.multiHop = true, true
				l.meshServer, l.meshNext = s, id
				l.meshQUIC = new(meshQUICMetrics)
				l.meshQUIC.cwnd.Store(65536)
				l.routesAt = time.Now()
				l.allow = func(p []byte) bool { return s.meshOutboundAllowed(p, id, nil) }
				return l
			}
			origin := makeLink("d")
			m.links["d"] = origin
			b, c := makeLink("b"), makeLink("c")
			b.routePaths = [][]string{{"b", "c"}}
			m.links["b"], m.links["c"] = b, c
			m.rebuildRoutesLocked()
			packet := smallPacket("10.77.1.1", "10.77.3.1")
			if !c.allow(packet) {
				t.Fatal("direct unavailable")
			}
			h := &meshHistory{requests: make(chan meshGap, 1)}
			c.history = h
			capture := &smallCapture{connection: c.conn}
			c.conn = capture
			stream := new(meshRepairTestStream)
			h.reliable = stream
			var sender meshSmallSender
			sent := time.Now()
			group := [][]byte{packet}
			switch mode {
			case "client":
				group[0] = smallPacket("10.77.1.2", "10.77.3.1")
			case "transit":
				group[0] = smallPacket("10.77.2.1", "10.77.3.1")
			case "wrong-target":
				group[0] = smallPacket("10.77.1.1", "10.77.3.2")
			case "mixed":
				group = append(group, smallPacket("10.77.1.1", "10.77.3.2"))
			case "after-switch":
				sent = sent.Add(100 * time.Millisecond)
			}
			var proof uint64
			if forward {
				src := "10.77.4.1"
				if mode == "forward-client" {
					src = "10.77.4.2"
				}
				group = append(group, smallPacket(src, "10.77.3.1"))
				if mode != "forward-no-proof" {
					proof = origin.trafficGeneration
					if mode == "forward-batch" {
						// Exercise both the checked ingress and its cached forwarding path.
						s.receiveMeshBatch(nodes[0], [][]byte{group[1], group[1]}, origin, nil, new(meshHostBatch))
						if len(c.queue) != 2 {
							t.Fatal("missing transit packets", len(c.queue))
						}
						group = group[:1]
						for i := 0; i < 2; i++ {
							item := <-c.queue
							if item.ingressGeneration != origin.trafficGeneration || item.ingress != "d" || !item.transit {
								t.Fatal("missing ingress identity")
							}
							proof = item.ingressGeneration
							group = append(group, append([]byte(nil), item.data[:item.n]...))
							overlayPackets.Put(item)
						}
					}
				}
			}
			if _, err := sender.sendBatch(c, group, sent, false, testIngress(group, proof)); err != nil {
				t.Fatal(err)
			}
			oldGap := strings.Contains(mode, "proof") && mode != "forward-no-proof"
			if oldGap {
				h.witness = true
				h.cache[1].when = sent.Add(-360 * time.Millisecond)
				if mode == "proof-stale" {
					h.cache[1].when = sent.Add(-550 * time.Millisecond)
				}
				if mode != "proof-late" {
					h.noteRequest(meshGap{1, 1})
				}
				if mode == "proof-retry" {
					h.cache[1].lastRetry = sent
				}
			}
			c.quality.setDegraded(true)
			m.rebuildRoutesLocked()
			if r, ok := m.route("c"); !ok || r.next != "b" || c.allow(packet) {
				t.Fatal("detour not selected")
			}
			now := time.Now().Add(150 * time.Millisecond)
			switch mode {
			case "forward-proof-revoked", "forward-revoked":
				nodes[1].Relay = false
			case "forward-replaced":
				origin.trafficGeneration++
			case "forward-disconnected":
				origin.conn.CloseWithError(0, "test")
			case "expired", "forward-expired":
				now = now.Add(300 * time.Millisecond)
			case "replaced":
				m.links["c"] = makeLink("c")
				m.links["c"].quality.setDegraded(true)
			case "withdrawn":
				delete(m.links, "c")
			case "changed":
				m.links["b"] = makeLink("b")
				m.links["b"].routePaths = b.routePaths
			case "cancelled":
				c.conn.CloseWithError(0, "test")
			}
			m.rebuildRoutesLocked()
			if (forward || oldGap) && h.cache[1].repairAllowed(c, now) {
				t.Fatal("unsolicited transit replay")
			}
			h.requests <- meshGap{1, 1}
			h.retry(c, now)
			got := len(capture.frames) - 1
			if stream.buf.Len() > 0 {
				got++
			}
			t.Logf("repaired=%d", got)
			want := 0
			if mode == "proof" || mode == "forward-proof" || mode == "repair" || mode == "forward" || mode == "forward-batch" {
				want = 1
			}
			if got != want {
				t.Fatal("wrong recovery decision")
			}
			if mode == "forward-batch" {
				var w meshSmallWindow
				for _, i := range []int{1, 0} {
					out, ok := w.decode(capture.frames[i], 1280, nil, c.meshQUIC)
					if !ok || len(out) != 3*i {
						t.Fatal("recovery duplicate or missing packet", i, len(out))
					}
				}
			}
		})
	}
}

// The writer may merge adjacent gaps. Only the ranges it actually
// dequeued before retirement can qualify, even after a ring wrap.
func TestMeshQueuedProofScope(t *testing.T) {
	h := newMeshHistory(new(meshQUICMetrics))
	h.witness = true
	for seq := uint64(1); seq <= 5; seq++ {
		h.remember(seq, make([]byte, meshSmallHeader), meshSmallHeader, time.Now())
	}
	h.pending = meshGap{1, 2}
	h.noteRequest(h.pending)
	h.expires = time.Now().Add(time.Second)
	h.requests <- meshGap{4, 4}
	h.foldBlocked(time.Now())
	for seq := uint64(1); seq <= 5; seq++ {
		want := seq == 1 || seq == 2 || seq == 4
		if h.cache[seq].requestedAt.IsZero() == want {
			t.Fatalf("wrong feedback evidence for %d", seq)
		}
	}
	h.remember(meshHistorySize+1, make([]byte, meshSmallHeader), meshSmallHeader, time.Now())
	h.noteRequest(meshGap{1, 2})
	if !h.cache[1].requestedAt.IsZero() {
		t.Fatal("stale request survived reuse")
	}
}
