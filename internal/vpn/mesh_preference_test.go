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
				peer.Connect = "passive"
				peer.Endpoint = ""
				peer.Endpoints = nil
				if i == 0 {
					peer.Connect = "active"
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
