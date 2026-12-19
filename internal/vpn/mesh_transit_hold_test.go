package vpn

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestMeshTransitHandover(t *testing.T) {
	for _, mode := range []string{"release", "early", "early-settle", "early-settle-withdraw", "early-settle-expire", "silent", "early-expire", "early-replace", "early-cap", "batch", "out-full", "revoke", "local-off", "replace", "withdraw", "expire", "no-offer", "untrusted", "ttl", "client", "overlap", "full"} {
		t.Run(mode, func(t *testing.T) {
			members := make([]MeshMember, 4)
			for i, id := range []string{"a", "b", "c", "d"} {
				ip := netip.AddrFrom4([4]byte{10, 77, byte(i + 1), 1})
				members[i] = MeshMember{ID: id, IP: ip, Pool: netip.PrefixFrom(ip, 24).Masked(), Relay: true}
			}
			s := &Server{cfg: Config{MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "a", Members: members}}}
			m := &meshNetwork{s: s, links: map[string]*overlayLink{}, routeWake: make(chan struct{}, 1)}
			s.mesh = m
			link := func(id string) *overlayLink {
				a, b := net.Pipe()
				conn := newRecordConnection(a)
				t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
				l := newOverlayTransportLink(conn, conn.control, s.cfg.Stats)
				l.routing, l.multiHop, l.meshNext = true, true, id
				l.routesAt = time.Now()
				l.routePaths = [][]string{{id, "c"}}
				m.links[id] = l
				return l
			}
			out, in := link("b"), link("d")
			selectVia := func(l *overlayLink) {
				m.routes.Store(&meshRouteTable{routes: map[string]meshRoute{
					"b": {next: "b", link: out, hops: 1, path: []string{"b"}},
					"c": {next: l.meshNext, link: l, hops: 2, path: []string{l.meshNext, "c"}},
				}})
			}
			selectVia(out)
			p := smallPacket("10.77.3.1", "10.77.2.1")
			switch mode {
			case "early", "early-settle", "early-settle-withdraw", "early-settle-expire", "silent", "early-expire", "early-replace", "early-cap":
				in.routePaths = nil
				in.topologyIDs = []string{"a", "c"}
			case "no-offer":
				in.routePaths = nil
			case "untrusted":
				members[3].Relay = false
			case "ttl":
				p[8] = 1
			case "client":
				p = smallPacket("10.77.3.2", "10.77.2.1")
			}
			want := make([]byte, len(p))
			meshTransitPacket(want, p)
			n := 1
			if mode == "batch" {
				n = 25
			}
			if mode == "early-cap" {
				n = 13
			}
			if mode == "full" {
				n = meshHandoverLimit/2 + 1
			}
			for i := 0; i < n; i++ {
				s.receiveMeshPacket(members[3], p, nil, in, true)
			}
			clear(p)
			if len(out.queue) != 0 {
				t.Fatal("sent on unselected reverse path")
			}
			switch mode {
			case "no-offer", "untrusted", "ttl", "client":
				if len(m.pendingIP) != 0 {
					t.Fatal("inadmissible packet held")
				}
				return
			case "full", "early-cap":
				if len(m.pendingIP) != n-1 || s.cfg.Stats.drops.Load() != 1 {
					t.Fatal("queue limit")
				}
				return
			}
			if len(m.pendingIP) != n {
				t.Fatal("not held")
			}
			now := time.Now()
			if len(in.routePaths) == 0 {
				advance := func() { m.drainHandoverAt(now, func() time.Time { return now }) }
				advance()
				if len(m.pendingIP) != 1 || len(out.queue) != 0 {
					t.Fatal("neighbor hint must wait for an offer")
				}
				switch mode {
				case "early-expire":
					now = now.Add(61 * time.Millisecond)
				case "early-replace":
					link("d")
				case "silent":
					in.routesAt = now.Add(time.Millisecond)
				case "early", "early-settle", "early-settle-withdraw", "early-settle-expire":
					in.routePaths = [][]string{{"d", "c"}}
					in.routesAt = now.Add(time.Millisecond)
					now = in.routesAt
				}
				advance()
				if mode == "early-settle" || mode == "early-settle-withdraw" || mode == "early-settle-expire" {
					if len(m.pendingIP) != 1 {
						t.Fatal("lost during proof")
					}
					until := m.pendingIP[0].until
					now = now.Add(meshRelaySettle)
					in.routesAt = now
					advance()
					if len(m.pendingIP) != 1 || m.pendingIP[0].until != until || len(out.queue) > 0 {
						t.Fatal("premature release or extended expiry")
					}
					switch mode {
					case "early-settle-withdraw":
						in.routePaths = nil
					case "early-settle-expire":
						now = until
					case "early-settle":
						mode = "early"
					}
					advance()
				}
				if mode != "early" {
					if len(out.queue) != 0 || len(m.pendingIP) != 0 || s.cfg.Stats.meshRejected.Load() != 1 {
						t.Fatal("early packet not rejected")
					}
					return
				}
			}
			selectVia(in)
			due := m.drainHandoverAt(now, func() time.Time { return now })
			if !due.After(now) || len(out.queue) != 0 {
				t.Fatal("did not wait for route publication")
			}
			switch mode {
			case "out-full":
				out.queue = make(chan *overlayPacket)
			case "revoke":
				members[3].Relay = false
			case "local-off":
				members[0].Relay = false
			case "replace":
				link("b")
			case "withdraw":
				in.routePaths = nil
			case "expire":
				due = now.Add(time.Second)
			case "overlap":
				m.routes.Load().routes["c"] = meshRoute{next: "d", link: in, hops: 2, path: []string{"d", "b"}}
			}
			m.drainHandoverAt(due, func() time.Time { return due })
			if len(m.pendingIP) != 0 {
				t.Fatal("did not drain")
			}
			if mode == "batch" {
				if len(out.queue) != n || s.cfg.Stats.meshTransitNotifies.Load() != 3 || s.cfg.Stats.meshTransitReleased.Load() != 25 || s.cfg.Stats.meshTransitHeld.Load() != 25 {
					t.Fatal("incorrect batch release")
				}
				return
			}
			if mode == "out-full" {
				if s.cfg.Stats.drops.Load() != 1 || s.cfg.Stats.meshReleased.Load() != 0 || s.cfg.Stats.meshTransitNotifies.Load() != 0 {
					t.Fatal("full queue accounted as release")
				}
				return
			}
			if mode != "release" && mode != "early" {
				if len(out.queue) != 0 || s.cfg.Stats.meshRejected.Load() != 1 {
					t.Fatal("unauthorized release")
				}
				return
			}
			if len(out.queue) != 1 || s.cfg.Stats.meshReleased.Load() != 1 {
				t.Fatal("not released")
			}
			got := <-out.queue
			if !bytes.Equal(got.data[:got.n], want) || got.ingress != "d" || got.ingressGeneration != in.trafficGeneration {
				t.Fatal("bad forwarding context")
			}
		})
	}
}

func TestMeshReturnTail(t *testing.T) {
	now := time.Now()
	members := []MeshMember{{ID: "a", Relay: true}, {ID: "b", Relay: true}, {ID: "c"}, {ID: "d", Relay: true}}
	s := &Server{cfg: Config{Stats: &Stats{}, Mesh: &MeshConfig{ID: "b", Members: members}}}
	m := &meshNetwork{s: s, links: map[string]*overlayLink{}, drains: map[string]meshDrain{}}
	for _, id := range []string{"a", "c"} {
		a, b := net.Pipe()
		c := newRecordConnection(a)
		t.Cleanup(func() { b.Close(); c.CloseWithError(0, "done") })
		l := newOverlayTransportLink(c, c.control, s.cfg.Stats)
		l.routing, l.multiHop, l.routesAt = true, true, now
		m.links[id] = l
	}
	old, direct := m.links["a"], m.links["c"]
	old.topologyIDs = []string{"b", "d"}
	d := meshDrain{link: old, via: "a", at: now, until: now.Add(meshDrainTTL), left: meshDrainLimit, path: []string{"a", "d", "c"}, selected: direct, selectedPath: []string{"c"}}
	m.drains["c"] = d
	m.routes.Store(&meshRouteTable{routes: map[string]meshRoute{"c": {link: direct, next: "c", hops: 1, path: []string{"c"}}}})
	if m.takeDrain(old, "a", "c") {
		t.Fatal("withdrawal without notice")
	}
	m.refreshInboundTailsLocked(old, []string{"c"})
	d = m.drains["c"]
	if !m.validInboundDrainLocked("c", d, now) || m.validDrainLocked("c", d, now) || m.validInboundDrainLocked("c", d, now.Add(96*time.Millisecond)) {
		t.Fatal("invalid outbound or expiry")
	}
	members[3].Relay = false
	if m.takeDrain(old, "a", "c") {
		t.Fatal("revoked middle relay")
	}
	members[3].Relay = true
	old.topologyIDs = []string{"b"}
	if m.takeDrain(old, "a", "c") {
		t.Fatal("lost middle relay")
	}
	old.topologyIDs = []string{"b", "d"}
	for i := 0; i < 32; i++ {
		if !m.takeDrain(old, "a", "c") {
			t.Fatal(i)
		}
		m.refreshInboundTailsLocked(old, []string{"c"})
	}
	if m.takeDrain(old, "a", "c") {
		t.Fatal("renewed spent tail")
	}
	m.drains["c"] = d
	m.refreshInboundTailsLocked(old, nil)
	if m.takeDrain(old, "a", "c") {
		t.Fatal("retained revoked notice")
	}
}

func TestMeshReturnRelayProof(t *testing.T) {
	now := time.Now()
	ad := &meshAddressAdvertisement{ID: "d", Relay: true, Expires: now.Add(time.Second).UnixNano()}
	state := &meshAddressState{records: map[string]*meshAddressAdvertisement{"d": ad}}
	cfg := &MeshConfig{ID: "b", addresses: state}
	m := &meshNetwork{s: &Server{cfg: Config{Mesh: cfg}}}
	if !m.returnRelayLocked("d", now) || m.returnRelayLocked("d", now.Add(time.Second)) || m.returnRelayLocked("other", now) {
		t.Fatal("invalid relay lifetime")
	}
	ad.Relay = false
	if m.returnRelayLocked("d", now) {
		t.Fatal("ignored signed withdrawal")
	}
	ad.Relay = true
	cfg.Members = []MeshMember{{ID: "d"}}
	if m.returnRelayLocked("d", now) {
		t.Fatal("ignored local denial")
	}
	cfg.Members[0].Relay = true
	state.mu.Lock()
	defer state.mu.Unlock()
	if m.returnRelayLocked("d", now) {
		t.Fatal("accepted proof during update")
	}
}
