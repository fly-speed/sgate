package vpn

import (
	"bytes"
	"slices"
	"testing"
	"time"
)

func TestMeshQualitySampling(t *testing.T) {
	now := time.Now()
	l := &overlayLink{started: now.Add(-5 * time.Second), meshQUIC: new(meshQUICMetrics)}
	m := l.meshQUIC
	m.rtt.Store(50000)
	m.sent.Store(1000)
	m.lost.Store(10)
	m.cwnd.Store(64 << 10)
	l.trafficTX.Store(5 << 20)
	l.measureQuality(now, true)
	v := l.quality.local
	if v.RTTMS != 50 || v.LossBP != 100 || v.AvailableKiB != 256 || v.TXKiB != 1024 {
		t.Fatal(v)
	}
	base := MeshQualitySnapshot{RTTMS: 50, TXKiB: 1024, AvailableKiB: 8192}
	for _, change := range []func(*MeshQualitySnapshot){
		func(x *MeshQualitySnapshot) { x.RTTMS += 50 },
		func(x *MeshQualitySnapshot) { x.LossBP = 200 },
		func(x *MeshQualitySnapshot) { x.AvailableKiB = 20 },
		func(x *MeshQualitySnapshot) { x.QueueMS = 20 },
	} {
		x := base
		change(&x)
		if x.score() <= base.score() {
			t.Fatal(x)
		}
	}
	l.measureQuality(now.Add(5*time.Second), true)
	if x := l.quality.local; x.LossBP != -1 || x.AvailableKiB != -1 || x.TXKiB != 0 || x.score() != 80 {
		t.Fatal(x)
	}
}
func TestMeshQualityDamping(t *testing.T) {
	var q meshQuality
	now := time.Now()
	sample := func(cost int) { now = now.Add(5 * time.Second); q.observe(cost, now) }
	for range 3 {
		sample(80)
	}
	for range 20 {
		sample(90)
		sample(70)
	}
	sample(400)
	sample(400)
	sample(80)
	if q.outgoing.Cost != 80 {
		t.Fatal("jitter or transient changed cost")
	}
	for range 3 {
		sample(160)
	}
	if q.outgoing.Cost != 160 {
		t.Fatal("degradation ignored")
	}
	for range 11 {
		sample(80)
	}
	if q.outgoing.Cost != 160 {
		t.Fatal("premature recovery")
	}
	sample(80)
	if q.outgoing.Cost != 80 {
		t.Fatal("did not recover")
	}
	q.receive(&meshMetric{Seq: 2, Score: 80, Cost: 100}, false, now)
	q.receive(&meshMetric{Seq: 1, Score: 80, Cost: 200}, false, now)
	q.receive(&meshMetric{Seq: 3, Score: 80, Cost: -1}, false, now)
	if q.outgoing.Cost != 100 {
		t.Fatal("old or malformed cost accepted")
	}
}

func meshDiamondFixture(t *testing.T) ([]*Server, []*memoryDevice) {
	nodes, _, dev := meshFixtureWithSetup(t, 4, false, func(nodes []*Server) {
		for i, s := range nodes {
			cfg := s.cfg.Mesh
			var keep []MeshMember
			for j, n := range cfg.Members {
				if i-j == 2 || j-i == 2 {
					continue
				}
				n.Relay = true
				keep = append(keep, n)
			}
			cfg.Members = keep
			cfg.LocalRelay = true
			if err := cfg.ConfigureAddresses(s.cfg.Network, cfg.local().Pool.String(), ""); err != nil {
				t.Fatal(err)
			}
		}
	}, "quic")
	return nodes, dev
}

func TestMeshQualityReroute(t *testing.T) {
	nodes, dev := meshDiamondFixture(t)
	// The worse direction (B to A) drives a shared A-B cost. Only change
	// observations; the live authenticated QUIC connections must stay up.
	a, b := nodes[0], nodes[1]
	id := func(i int) string { return nodes[i].cfg.Mesh.ID }
	now := time.Now()
	change := func(score int) {
		b.mesh.mu.Lock()
		link := b.mesh.links[id(0)]
		link.quality.outgoing.Seq++
		seq := link.quality.outgoing.Seq
		link.quality.outgoing.Score = score
		link.quality.outgoing.Cost = meshDefaultCost
		b.mesh.mu.Unlock()
		b.mesh.publishTopology()
		await(t, "peer score", func() bool {
			a.mesh.mu.Lock()
			defer a.mesh.mu.Unlock()
			return a.mesh.links[id(1)].quality.peer.Seq == seq
		})
		a.mesh.mu.Lock()
		l := a.mesh.links[id(1)]
		for range 14 {
			now = now.Add(5 * time.Second)
			l.quality.received = now
			l.measureQuality(now, true)
		}
		a.mesh.mu.Unlock()
		a.mesh.publishTopology()
	}
	check := func(path []int) {
		t.Helper()
		await(t, "symmetric weighted path", func() bool {
			rev := slices.Clone(path)
			slices.Reverse(rev)
			for _, p := range [][]int{path, rev} {
				for k := 0; k < len(p)-1; k++ {
					r, ok := nodes[p[k]].mesh.route(id(p[len(p)-1]))
					if !ok || r.next != id(p[k+1]) || r.hops != len(p)-k-1 {
						return false
					}
				}
			}
			return true
		})
		for _, pair := range [][2]int{{0, 1}, {1, 0}} {
			i, j := pair[0], pair[1]
			p := ipPacket(nodes[i].cfg.gateway().String(), nodes[j].cfg.gateway().String(), 100)
			want := bytes.Clone(p)
			for h := 2; h < len(path); h++ {
				meshTransitPacket(want, bytes.Clone(want))
			}
			dev[i].out <- p
			receivePacket(t, dev[j], want)
		}
	}
	check([]int{0, 1})
	// A non-owner experiencing timeouts must be able to signal the
	// owner without closing the authenticated direct connection.
	b.mesh.mu.Lock()
	link := b.mesh.links[id(0)]
	b.mesh.mu.Unlock()
	for _, bad := range []bool{true, false} {
		b.mesh.mu.Lock()
		link.quality.setDegraded(bad)
		b.mesh.mu.Unlock()
		b.mesh.publishTopology()
		if bad {
			check([]int{0, 3, 2, 1})
		} else {
			check([]int{0, 1})
		}
		b.mesh.mu.Lock()
		same := b.mesh.links[id(0)] == link
		b.mesh.mu.Unlock()
		if !same {
			t.Fatal("direct link replaced")
		}
	}
	check([]int{0, 1})
	change(400)
	check([]int{0, 3, 2, 1})
	for _, n := range a.MeshNodes() {
		if n.ID == id(1) && (n.Connections != 1 || n.Traffic == nil || n.Hops != 3) {
			t.Fatal(n)
		}
	}
	change(40)
	check([]int{0, 1})
}

func TestMeshStallRecovery(t *testing.T) {
	var q meshQuality
	q.outgoing.Cost = 60
	m := new(meshQUICMetrics)
	now := time.Now()
	step := func(count uint64, n uint32, ack bool) bool {
		now = now.Add(time.Second)
		m.pto.Add(count)
		m.consecutivePTO.Store(n)
		if ack {
			m.acked.Add(1)
		}
		return q.sampleStall(now, m)
	}
	if step(45, 0, true) || step(6, 0, true) || step(0, 0, true) || step(2, 2, false) {
		t.Fatal("stale counter or isolated loss")
	}
	if !step(2, 4, false) || q.edgeCost() != meshMaxCost {
		t.Fatal("missing stall")
	}
	var peer meshQuality
	first := q.outgoing
	peer.receive(&first, false, now)
	if peer.edgeCost() != meshMaxCost || peer.outgoing.Degraded {
		t.Fatal("asymmetric or echoed")
	}
	for i := 0; i < 15; i++ {
		if step(0, 0, true) {
			t.Fatal("premature recovery")
		}
	}
	if step(1, 1, false) {
		t.Fatal("unstable")
	}
	for i := 0; i < 15; i++ {
		if step(0, 0, true) {
			t.Fatal("short cooldown")
		}
	}
	if !step(0, 0, true) || q.edgeCost() != 60 {
		t.Fatal("no recovery")
	}
	peer.receive(&q.outgoing, false, now)
	peer.receive(&first, false, now)
	if peer.edgeCost() != 60 {
		t.Fatal("stale outage")
	}
	if step(3, 1, true) || !step(3, 1, true) {
		t.Fatal("persistent loss with occasional ACKs")
	}
}

func TestMeshStallReconnect(t *testing.T) {
	now := time.Now()
	old := &overlayLink{}
	old.quality.peer.Degraded = true
	m := &meshNetwork{links: map[string]*overlayLink{"b": old}}
	m.rememberStallLocked("b", old, now)
	next := &overlayLink{started: now.Add(time.Second), multiHop: true, heartbeat: time.Second}
	m.restoreStallLocked("b", next)
	if !next.quality.outgoing.Degraded || next.quality.peer.Degraded {
		t.Fatal("alarm or stale peer copied incorrectly")
	}
	m.links["b"] = next
	m.rememberStallLocked("b", old, now)
	if len(m.unstable) > 0 {
		t.Fatal("stale generation revived alarm")
	}
	m.rememberStallLocked("b", next, now)
	late := &overlayLink{started: now.Add(time.Minute), multiHop: true, heartbeat: time.Second}
	m.restoreStallLocked("b", late)
	if late.quality.outgoing.Degraded {
		t.Fatal("expired alarm")
	}
	for i := 0; i < 24; i++ {
		tick := next.started.Add(time.Duration(i) * time.Second)
		if i == 4 || i == 9 {
			next.quality.stall.tcpReply = tick
		}
		if next.quality.sampleStall(tick, nil) {
			t.Fatal("TCP recovered without fresh round trips")
		}
	}
	for i := 24; i <= 40; i++ {
		tick := next.started.Add(time.Duration(i) * time.Second)
		if i%5 == 4 {
			next.quality.stall.tcpReply = tick
		}
		next.quality.sampleStall(tick, nil)
	}
	if next.quality.outgoing.Degraded {
		t.Fatal("TCP fallback never recovered")
	}
	next.endReason.Store(&overlayEndReason{"control_read", "timeout"})
	m.rememberStallLocked("b", next, now)
	if !m.unstable["b"].After(now) {
		t.Fatal("TCP control timeout did not protect subsequent reconnect")
	}
}

// Replay D->C UDP digest counts for seconds 409..420. Unmatched
// packets model QUIC time-threshold losses, not actual ACK timestamps.
func TestMeshStallLossTrace(t *testing.T) {
	var q meshQuality
	m := new(meshQUICMetrics)

	now := time.Unix(100, 0)
	step := func(sent, missing uint64) bool {
		m.smallFrames.Add(sent)
		m.acked.Add(sent - missing)
		m.timeLoss.Add(missing)
		now = now.Add(time.Second)
		return q.sampleStall(now, m)
	}
	step(80, 0)
	for i, p := range [][2]uint64{{81, 11}, {43, 20}, {43, 15}, {60, 11}, {54, 15}, {51, 17}, {55, 17}, {51, 17}, {52, 21}, {54, 19}, {56, 20}, {73, 8}} {
		if changed := step(p[0], p[1]); changed != (i == 2) || q.outgoing.Degraded != (i >= 2) {
			t.Fatalf("sample %d changed=%t degraded=%t", i, changed, q.outgoing.Degraded)
		}
	}
	for i := 0; i < 16; i++ {
		if step(80, 0) != (i == 14) {
			t.Fatalf("unexpected recovery at %d", i)
		}
	}
	for i := 0; i < 5; i++ {
		m.reorderLoss.Add(30)
		if step(90, 10) || step(8, 7) || step(40, 20) || step(80, 0) {
			t.Fatal("false alarm")
		}
	}
}

func TestMeshStallSpuriousPTO(t *testing.T) {
	var q meshQuality
	m := new(meshQUICMetrics)
	now := time.Unix(200, 0)
	q.sampleStall(now, m)
	step := func(ack, loss uint64) bool {
		now = now.Add(time.Second)
		m.acked.Add(ack)
		m.timeLoss.Add(loss)
		m.pto.Add(3)
		return q.sampleStall(now, m)
	}
	if step(64, 0) || step(80, 0) || step(1, 0) || step(64, 0) {
		t.Fatal("healthy progress with spurious PTO downgraded link")
	}
	if step(64, 4) || !step(64, 4) {
		t.Fatal("persistent PTO with loss should downgrade")
	}
}

// D to C, 00:35:19 run, seconds 208..219. Public digest mismatches
// model time loss. Retry counts per second are synthetic, so exercise
// both the corroborated case and the original threshold as a control.
func TestMeshStallCorroboratedBurst(t *testing.T) {
	trace := [][2]uint64{{80, 9}, {76, 13}, {66, 12}, {60, 16}, {74, 7}, {61, 15}, {65, 7}, {54, 14}, {56, 14}, {77, 11}, {61, 17}, {45, 16}}
	for _, retries := range []uint64{0, 2, 3} {
		var q meshQuality
		m := new(meshQUICMetrics)
		now := time.Unix(200, 0)
		q.sampleStall(now, m)
		step := func(n, lost, repairs uint64) bool {
			now = now.Add(time.Second)
			m.acked.Add(n - lost)
			m.timeLoss.Add(lost)
			m.smallFrames.Add(n)
			m.gapRetries.Add(repairs)
			return q.sampleStall(now, m)
		}
		for i := 0; i < 3; i++ {
			if step(100, 9, retries) || step(50, 7, retries) || step(80, 8, retries) || step(80, 0, retries) {
				t.Fatal("unconfirmed degradation")
			}
		}
		at := 8
		if retries >= 3 {
			at = 1
		}
		for i, x := range trace {
			if step(x[0], x[1], retries) != (i == at) || q.outgoing.Degraded != (i >= at) {
				t.Fatalf("sample=%d retries=%d", i, retries)
			}
		}
		for i := 0; i < 16; i++ {
			if step(80, 0, 0) != (i == 15) {
				t.Fatalf("recovery at %d", i)
			}
		}
	}
}

func TestMeshCapacityCredit(t *testing.T) {
	var q meshQuality
	v := MeshQualitySnapshot{RTTMS: 210, AvailableKiB: -1, LossBP: -1}
	now := time.Now()
	if q.capacityScore(v, 0, now) != v.score() || q.capacityScore(v, 2048, now) != 190 || q.capacityScore(v, 0, now.Add(time.Minute)) != 190 || q.capacityScore(v, 0, now.Add(6*time.Minute)) != v.score() {
		t.Fatal("capacity memory")
	}
	q.capacityScore(v, 2048, now)
	v.LossBP = 250
	if q.capacityScore(v, 2048, now) != v.score() || !q.fastUntil.IsZero() {
		t.Fatal("masked impairment")
	}
}

func TestMeshRecoveredTCPThroughput(t *testing.T) {
	var q meshQuality
	now := time.Now()
	v := MeshQualitySnapshot{RTTMS: 210, LossBP: 850, AvailableKiB: -1}
	if score := q.capacityScore(q.tcpRouteSample(v, 2700, now), 2700, now); score >= 240 {
		t.Fatal("fast TCP displaced by slow relay", score)
	}
	if q.tcpRouteSample(v, 100, now).LossBP != 850 {
		t.Fatal("masked stalled TCP")
	}
	v.QueueMS = 30
	if q.tcpRouteSample(v, 2700, now).LossBP != 850 {
		t.Fatal("masked queue pressure")
	}
}

func TestMeshAdaptiveCostHandoff(t *testing.T) {
	for _, c := range []int{0, 40, 60, 230, 450, meshMaxCost} {
		old := meshQuality{outgoing: meshMetric{Cost: c, Seq: 90, Degraded: true}}
		var q meshQuality
		q.inheritCost(&old)
		want := meshDefaultCost
		if c == 230 || c == 450 {
			want = c
		}
		if q.edgeCost() != want || q.outgoing.Seq != 0 {
			t.Fatal(c, q.outgoing)
		}
		if want >= 130 {
			for i := 0; i < 3; i++ {
				q.observe(120, time.Now())
			}
			if q.edgeCost() != want {
				t.Fatal("premature shortcut")
			}
			q.outgoing.Degraded = true
			if q.edgeCost() != meshMaxCost {
				t.Fatal("masked failure")
			}
			q.outgoing.Degraded = false
		}
		for i := 0; i < 3; i++ {
			q.observe(120, time.Now().Add(time.Minute))
		}
		if q.edgeCost() != 120 {
			t.Fatal(q.outgoing)
		}
	}
	now := time.Now()
	var h meshEndpointHold
	for _, n := range []int{2, 4, 8, 10, 10} {
		h = h.failed(now, time.Minute)
		if h.delay != time.Duration(n)*time.Minute {
			t.Fatal(h)
		}
		now = h.until
	}
	if h.failed(now.Add(time.Hour), time.Minute).delay != 2*time.Minute {
		t.Fatal("stale hold")
	}
}

func TestMeshAdaptiveColdCost(t *testing.T) {
	now := time.Now()
	q := meshQuality{tcp: meshSample{at: now}}
	for _, v := range []int{540, 220, 230} {
		q.observe(v, now)
	}
	if q.edgeCost() != 220 {
		t.Fatal(q.edgeCost())
	}
}

func TestMeshAdaptiveRecoverDetour(t *testing.T) {
	now := time.Now()
	for _, v := range [][2]int{{570, 262}, {262, 207}} {
		var q meshQuality
		q.inheritCost(&meshQuality{outgoing: meshMetric{Cost: v[0]}})
		q.tcp.rtt = 205 * time.Millisecond
		for range 3 {
			q.observe(v[1], now)
		}
		if q.edgeCost() != v[0] {
			t.Fatal("unconfirmed recovery")
		}
		q.peer.Score = v[1]
		if v[0] == 262 {
			q.changed = now
			q.provenUntil = now.Add(time.Second * 30)
		}
		for range 2 {
			q.observe(v[1], now)
		}
		if q.edgeCost() != v[0] {
			t.Fatal("transient sample")
		}
		q.observe(v[1], now)
		if q.edgeCost() != v[1] {
			t.Fatal("stale cost", q.edgeCost())
		}
	}
}
