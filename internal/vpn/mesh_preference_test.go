package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestMeshPreferenceEndpointOrder(t *testing.T) {
	n := MeshMember{Endpoints: []string{"quic://127.0.0.1:10", "udp://127.0.0.1:11", "tcp://127.0.0.1:12", "wss://127.0.0.1:13"}}
	l := &overlayLink{preference: true, wire: "tcp", dialEndpoint: n.Endpoints[2]}
	if preferredMeshEndpoint(n, l) != n.Endpoints[0] {
		t.Fatal("QUIC not selected")
	}
	l.dialEndpoint = n.Endpoints[0]
	l.wire = "quic"
	if preferredMeshEndpoint(n, l) != "" {
		t.Fatal("preferred link probed unnecessarily")
	}
	l.preference = false
	l.dialEndpoint = n.Endpoints[2]
	if preferredMeshEndpoint(n, l) != "" {
		t.Fatal("old peer was probed")
	}
	n.Endpoints = []string{"tcp://127.0.0.1:12", "quic://127.0.0.1:10"}
	l.preference = true
	l.wire = "tcp"
	if preferredMeshEndpoint(n, l) != "" {
		t.Fatal("explicit user order overridden")
	}
}

func TestMeshProtocolPreferenceAuthenticatesAndDebounces(t *testing.T) {
	var quicOK atomic.Bool
	var probeCount atomic.Int64
	var single, permit, breakCandidate atomic.Bool
	var brokenCandidates atomic.Int64
	policy := meshPreferencePolicy{scan: 10 * time.Millisecond, settle: 20 * time.Millisecond, successGap: 20 * time.Millisecond, cooldown: 500 * time.Millisecond, backoff: 30 * time.Millisecond, maxBackoff: 100 * time.Millisecond, confirm: 20 * time.Millisecond, drain: 20 * time.Millisecond, successes: 3}
	nodes, _, devices := meshFixtureWithSetup(t, 2, false, func(nodes []*Server) {
		for i, s := range nodes {
			s.cfg.Mesh.Members = append([]MeshMember(nil), s.cfg.Mesh.Members...)
			for j := range s.cfg.Mesh.Members {
				peer := &s.cfg.Mesh.Members[j]
				if i == j {
					continue
				}

				peer.Endpoints = nil
				if i == 0 {
					peer.Endpoints = []string{"quic://" + nodes[j].mesh.listener.quic.Addr().String(), "tcp://" + nodes[j].mesh.listener.tcp.Addr().String()}
				}
			}
			s.mesh.preferencePolicy = &policy
			s.mesh.dialTransport = func(ctx context.Context, n MeshMember, endpoint string, cfg *tls.Config, stats *Stats) (*meshConnection, error) {
				wire, _, _ := meshEndpoint(endpoint)
				if wire == "quic" && !quicOK.Load() {
					return nil, errors.New("QUIC temporarily unavailable")
				}
				conn, err := dialMeshTransport(ctx, n, endpoint, cfg, stats)
				if err == nil && wire == "quic" && breakCandidate.Load() {
					brokenCandidates.Add(1)
					go func() { time.Sleep(25 * time.Millisecond); conn.CloseWithError(0, "candidate unstable") }()
				}
				return conn, err
			}
			s.mesh.preferenceProbe = func(context.Context, MeshMember, string) bool {
				probeCount.Add(1)
				if single.Load() {
					return permit.CompareAndSwap(true, false)
				}
				return quicOK.Load()
			}
		}
	}, "dual")
	a, b := nodes[0], nodes[1]
	peer := b.cfg.Mesh.ID
	snapshot := func() *overlayLink { a.mesh.mu.Lock(); defer a.mesh.mu.Unlock(); return a.mesh.links[peer] }
	old := snapshot()
	if old.wire != "tcp" || !old.preference {
		t.Fatal("not a negotiated fallback")
	}
	time.Sleep(120 * time.Millisecond)
	if snapshot() != old || old.conn.Context().Err() != nil || probeCount.Load() == 0 {
		t.Fatal("failed probes disturbed fallback")
	}
	// One successful observation followed by failure cannot trigger a replacement.
	single.Store(true)
	permit.Store(true)
	quicOK.Store(true)
	time.Sleep(100 * time.Millisecond)
	quicOK.Store(false)
	single.Store(false)
	time.Sleep(50 * time.Millisecond)
	if snapshot() != old {
		t.Fatal("short availability caused flapping")
	}
	breakCandidate.Store(true)
	quicOK.Store(true)
	await(t, "unstable candidate attempted", func() bool { return brokenCandidates.Load() > 0 })
	time.Sleep(80 * time.Millisecond)
	if snapshot() != old || old.conn.Context().Err() != nil {
		t.Fatal("failed candidate displaced healthy fallback")
	}
	breakCandidate.Store(false)
	await(t, "prefer QUIC after repeated success", func() bool { return snapshot().wire == "quic" })
	upgraded := snapshot()
	if upgraded == old {
		t.Fatal("link not replaced")
	}
	for _, pair := range [][2]int{{0, 1}, {1, 0}} {
		packet := ipPacket(nodes[pair[0]].cfg.gateway().String(), nodes[pair[1]].cfg.gateway().String(), 160)
		devices[pair[0]].out <- packet
		receivePacket(t, devices[pair[1]], packet)
	}
	quicOK.Store(false)
	upgraded.conn.CloseWithError(0, "test QUIC failed again")
	await(t, "TCP fallback after preferred failure", func() bool { return snapshot() != nil && snapshot().wire == "tcp" })
	fallback := snapshot()
	quicOK.Store(true)
	time.Sleep(150 * time.Millisecond)
	if snapshot() != fallback {
		t.Fatal("cooldown failed to suppress immediate promotion")
	}
	await(t, "QUIC recovers after cooldown", func() bool { return snapshot().wire == "quic" })
	for _, s := range nodes {
		for _, n := range s.MeshNodes() {
			if !n.Self && n.Connections != 1 {
				t.Fatal("duplicate published link", n)
			}
		}
	}
}

func TestMeshPreferenceReplacementGuards(t *testing.T) {
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	t.Cleanup(func() { b.Close(); conn.CloseWithError(0, "test") })
	old := newOverlayTransportLink(conn, conn.control, &Stats{})
	old.preference = true
	old.selectionID = "bound-session"
	old.wire = "tcp"
	n := MeshMember{ID: "peer"}
	m := &meshNetwork{initiators: map[string]string{"peer": "origin"}, upgradeAfter: map[string]time.Time{}}
	if !m.upgradeAllowedLocked(old, n, "quic", "origin", "bound-session") {
		t.Fatal("valid upgrade rejected")
	}
	for _, tc := range []struct{ wire, initiator, token string }{{"wss", "origin", "bound-session"}, {"tcp", "origin", "bound-session"}, {"quic", "other", "bound-session"}, {"quic", "origin", "stale-session"}} {
		if m.upgradeAllowedLocked(old, n, tc.wire, tc.initiator, tc.token) {
			t.Fatal("unsafe replacement accepted", tc)
		}
	}
	m.upgradeAfter[n.ID] = time.Now().Add(time.Minute)
	if m.upgradeAllowedLocked(old, n, "quic", "origin", "bound-session") {
		t.Fatal("cooldown ignored")
	}
	h, peer := meshHello{SelectionNonce: meshNonce()}, meshHello{SelectionNonce: meshNonce()}
	if meshSelectionID("a", "b", h, peer) != meshSelectionID("b", "a", peer, h) {
		t.Fatal("session binding differs across peers")
	}
	peer.SelectionNonce = "bad"
	if meshSelectionID("a", "b", h, peer) != "" {
		t.Fatal("malformed binding accepted")
	}
}

func TestMeshAdaptiveTrend(t *testing.T) {
	var trend meshTrend
	s := meshSample{at: time.Now(), rtt: 100 * time.Millisecond}
	trend.update(s)
	step := func(kib, lost uint64, ms int) bool {
		s.at = s.at.Add(2 * time.Second)
		s.bytes += kib * 2048
		s.sent += 1000
		s.lost += lost
		s.rtt = time.Duration(ms) * time.Millisecond
		return trend.update(s)
	}
	if step(4096, 0, 100) || step(160, 100, 500) || step(4096, 0, 100) {
		t.Fatal("transient loss")
	}
	for range 5 {
		if step(50, 0, 100) {
			t.Fatal("application limited")
		}
	}
	if step(150, 50, 100) || step(150, 50, 100) || !step(150, 50, 100) {
		t.Fatal("expected sustained throughput collapse and loss")
	}
	if step(4096, 0, 100) {
		t.Fatal("did not recover")
	}
	n := MeshMember{Endpoints: []string{"tcp://127.0.0.1:123", "quic://127.0.0.1:123"}}
	l := &overlayLink{preference: true, adaptive: true, wire: "tcp", dialEndpoint: n.Endpoints[0]}
	if adaptiveEndpoint(n, l, false) != "" || adaptiveEndpoint(n, l, true) != n.Endpoints[1] {
		t.Fatal("incorrect fallback")
	}
	l.adaptive = false
	if adaptiveEndpoint(n, l, true) != "" {
		t.Fatal("legacy downgrade")
	}
}

func TestMeshAdaptiveTCPReturn(t *testing.T) {
	t.Run("distinctPorts", func(t *testing.T) { testMeshTCPReturn(t, false) })
	t.Run("coldSamePort", func(t *testing.T) { testMeshTCPReturn(t, true) })
}
func testMeshTCPReturn(t *testing.T, cold bool) {
	var available atomic.Bool
	policy := meshPreferencePolicy{scan: 10 * time.Millisecond, settle: 50 * time.Millisecond, successGap: 20 * time.Millisecond, cooldown: time.Second, backoff: 50 * time.Millisecond, maxBackoff: 100 * time.Millisecond, confirm: 20 * time.Millisecond, drain: 20 * time.Millisecond, successes: 3}
	if cold {
		policy.settle = 15 * time.Second
		policy.successGap = 5 * time.Second
	}
	nodes, _, devices := meshFixtureWithSetup(t, 2, false, func(nodes []*Server) {
		for i, s := range nodes {
			s.cfg.Mesh.Members = append([]MeshMember(nil), s.cfg.Mesh.Members...)
			for j := range s.cfg.Mesh.Members {
				s.cfg.Mesh.Members[j].IP = s.cfg.Mesh.Members[j].Pool.Addr().Next()
				if i == j {
					continue
				}
				peer := &s.cfg.Mesh.Members[j]
				peer.Endpoints = nil
				if i == 0 {
					peer.Endpoints = []string{"tcp://" + nodes[j].mesh.listener.tcp.Addr().String(), "quic://" + nodes[j].mesh.listener.quic.Addr().String()}
					if cold {
						peer.Endpoints[1] = "quic://" + nodes[j].mesh.listener.tcp.Addr().String()
					}
				}
			}
			s.mesh.preferencePolicy = &policy
			s.mesh.dialTransport = func(ctx context.Context, n MeshMember, ep string, cfg *tls.Config, stats *Stats) (*meshConnection, error) {
				if wire, _, _ := meshEndpoint(ep); wire == "tcp" && !available.Load() {
					return nil, errors.New("temporarily unavailable")
				}
				// The fixture uses ephemeral, distinct ports. Remap only the UDP socket.
				if wire, _, _ := meshEndpoint(ep); cold && wire == "quic" {
					ep = "quic://" + nodes[1].mesh.listener.quic.Addr().String()
				}
				return dialMeshTransport(ctx, n, ep, cfg, stats)
			}
		}
	}, "dual")
	m := nodes[0].mesh
	wire := func() string {
		m.mu.Lock()
		defer m.mu.Unlock()
		if l := m.links[nodes[1].cfg.Mesh.ID]; l != nil {
			return l.wire
		}
		return ""
	}
	if wire() != "quic" {
		t.Fatal("missing fallback")
	}
	available.Store(true)
	if cold {
		deadline := time.Now().Add(8 * time.Second)
		for wire() != "tcp" && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if wire() != "tcp" {
			t.Fatal("TCP-first cold fallback missed early recovery")
		}
	} else {
		await(t, "return to configured TCP", func() bool { return wire() == "tcp" })
	}
	for i := range 2 {
		packet := ipPacket(nodes[i].cfg.gateway().String(), nodes[1-i].cfg.gateway().String(), 160)
		devices[i].out <- packet
		receivePacket(t, devices[1-i], packet)
	}
}

func TestMeshAdaptiveSparseLoss(t *testing.T) {
	var trend meshTrend
	s := meshSample{at: time.Now(), rtt: 210 * time.Millisecond}
	trend.update(s)
	for i, d := range []uint64{2, 0, 1, 0, 2, 1, 0, 0} {
		s.at = s.at.Add(2 * time.Second)
		s.sent += 12
		s.bytes += 8192
		s.lost += d
		if trend.update(s) != (i >= 5) {
			t.Fatalf("sparse interval %d", i)
		}
	}
	for i := range 2 {
		s.at = s.at.Add(2 * time.Second)
		s.bytes += 4 << 20
		s.sent += 3000
		if trend.update(s) != (i == 0) {
			t.Fatal("healthy recovery")
		}
	}
}

func TestMeshAdaptiveRecoveredDuringProbe(t *testing.T) {
	s := meshSample{at: time.Now(), rtt: 200 * time.Millisecond}
	tr := meshTrend{prev: s, until: s.at.Add(time.Minute), bad: 5}
	p := s
	s.at = s.at.Add(2 * time.Second)
	s.bytes += 9 << 20
	s.sent += 6800
	if !meshBulkRecovered(p, s) || tr.update(s) {
		t.Fatal("recovered transfer still marked for migration")
	}
	s.lost++
	if meshBulkRecovered(p, s) {
		t.Fatal("ignored fresh loss")
	}
}

func TestMeshAdaptiveThinWAN(t *testing.T) {
	var tr meshTrend
	s := meshSample{at: time.Now(), rtt: 185 * time.Millisecond}
	tr.update(s)
	for i := 0; i < 12; i++ {
		s.sent += 12
		s.bytes += 2048
		if i < 6 {
			s.lost += 2
		}
		s.at = s.at.Add(2 * time.Second)
		tr.update(s)
		if i == 5 && !tr.lossyControlPath() {
			t.Fatal("ignored persistent loss")
		}
		if i == 11 && tr.lossyControlPath() {
			t.Fatal("stale loss")
		}
	}
}

func TestMeshPreferenceReturnGuard(t *testing.T) {
	var g meshReturnGuard
	now := time.Now()
	tr := meshTrend{prev: meshSample{rtt: 185 * time.Millisecond}}
	tr.history[1] = meshSample{sent: 20, lost: 3}
	if g.deferReturn(&tr, now, false) {
		t.Fatal("one burst")
	}
	tr.history[4] = meshSample{sent: 20, lost: 1}
	if !g.deferReturn(&tr, now, false) {
		t.Fatal("repeated loss")
	}
	tr.history = [6]meshSample{}
	if !g.deferReturn(&tr, now.Add(60*time.Second), false) || g.deferReturn(&tr, now, true) || g.deferReturn(&tr, now.Add(91*time.Second), false) {
		t.Fatal("hold or failover")
	}
	q := new(meshQUICMetrics)
	if !meshQUICReady(q) || !meshQUICReady(nil) {
		t.Fatal("clean candidate")
	}
	q.lost.Add(1)
	if meshQUICReady(q) {
		t.Fatal("candidate loss")
	}
	q.lost.Store(0)
	q.pto.Add(1)
	if meshQUICReady(q) {
		t.Fatal("candidate timeout")
	}
}

func TestMeshPreferenceSparseRecovery(t *testing.T) {
	now := time.Now()
	tr := meshTrend{prev: meshSample{at: now, rtt: 180 * time.Millisecond}, until: now.Add(30 * time.Second)}
	for i := range tr.history {
		tr.history[i] = meshSample{at: now.Add(-time.Duration(6-i) * 2 * time.Second), bytes: 5000, sent: 20, lost: 1}
	}
	if !tr.weakDatagrams() || tr.tcpStalled() {
		t.Fatal("lossy but progressing")
	}
	var g meshReturnGuard
	if !g.deferReturn(&tr, now, tr.tcpStalled()) {
		t.Fatal("stale degradation bypassed guard")
	}
	for i := 3; i < 6; i++ {
		tr.history[i].bytes = 0
	}
	if !tr.tcpStalled() || g.deferReturn(&tr, now, tr.tcpStalled()) {
		t.Fatal("blocked real stall")
	}
	tr.history = [6]meshSample{}
	if tr.tcpStalled() || tr.weakDatagrams() {
		t.Fatal("idle")
	}
}
