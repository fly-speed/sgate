package vpn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

type meshPreferencePolicy struct {
	scan, settle, successGap, cooldown, backoff, maxBackoff, confirm, drain time.Duration
	successes                                                               int
}

var defaultMeshPreferencePolicy = meshPreferencePolicy{scan: 2 * time.Second, settle: 15 * time.Second, successGap: 5 * time.Second, cooldown: 60 * time.Second, backoff: 10 * time.Second, maxBackoff: 60 * time.Second, confirm: 2 * time.Second, drain: 250 * time.Millisecond, successes: 3}

func (m *meshNetwork) preferenceTiming() meshPreferencePolicy {
	if m.preferencePolicy != nil {
		return *m.preferencePolicy
	}
	return defaultMeshPreferencePolicy
}
func meshWirePriority(wire string) int {
	switch wire {
	case "quic":
		return 0
	case "udp":
		return 1
	case "tcp":
		return 2
	case "wss":
		return 3
	}
	return 4
}
func preferredMeshEndpoint(n MeshMember, l *overlayLink) string {
	if l == nil || !l.preference || l.dialEndpoint == "" {
		return ""
	}
	for _, endpoint := range n.endpoints() {
		if endpoint == l.dialEndpoint {
			break
		}
		wire, _, err := meshEndpoint(endpoint)
		if err == nil && (meshWirePriority(wire) < meshWirePriority(l.wire) || l.adaptive && adaptivePair(wire, l.wire)) {
			return endpoint
		}
	}
	return ""
}
func meshSelectionID(local, remote string, h, peer meshHello) string {
	a, e1 := hex.DecodeString(h.SelectionNonce)
	b, e2 := hex.DecodeString(peer.SelectionNonce)
	if e1 != nil || e2 != nil || len(a) != 32 || len(b) != 32 {
		return ""
	}
	if local > remote {
		a, b = b, a
	}
	hash := sha256.New()
	hash.Write([]byte("sgate-mesh-selection-v1"))
	hash.Write(a)
	hash.Write(b)
	return hex.EncodeToString(hash.Sum(nil))
}

type meshUpgradeAttempt struct {
	failover bool
	limit    time.Duration
	from     *overlayLink
	ready    chan bool
}
type meshPreferenceMessage struct {
	Kind     string `json:"kind"`
	Sequence int    `json:"sequence,omitempty"`
}

func meshPreferenceExchange(ctx context.Context, st controlChannel, dial bool, interval, limit time.Duration, candidate *meshQUICMetrics, recoveringTCP bool) error {
	// Authenticated candidate traffic is kept separate from the active route.
	// The old connection remains usable throughout readiness confirmation.
	deadline := time.Now().Add(8 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	st.SetDeadline(deadline)
	defer st.SetDeadline(time.Time{})
	write := func(kind string, seq int) error { return writeJSON(st, meshPreferenceMessage{kind, seq}) }
	read := func(kind string, seq int) error {
		var msg meshPreferenceMessage
		if err := readJSON(st, &msg); err != nil {
			return err
		}
		if msg.Kind != kind || msg.Sequence != seq {
			return errors.New("invalid mesh preference readiness")
		}
		return nil
	}
	if dial {
		if err := read("mesh-prefer-ready", 0); err != nil {
			return err
		}
		repaired := false
		if recoveringTCP {
			interval = min(interval, 250*time.Millisecond)
		}
		for seq := 0; seq < 3; seq++ {
			if seq > 0 {
				timer := time.NewTimer(interval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
			start := time.Now()
			if err := write("mesh-prefer-ping", seq); err != nil {
				return err
			}
			if err := read("mesh-prefer-pong", seq); err != nil {
				return err
			}
			if elapsed := time.Since(start); limit > 0 && elapsed > limit {
				// A single repaired TCP segment need not veto two timely
				// authenticated replies. Neither the deadline nor the
				// checks for a return to QUIC are relaxed.
				if recoveringTCP && !repaired && elapsed <= min(3*limit, 1200*time.Millisecond) {
					repaired = true
					continue
				}
				return errors.New("candidate RTT too high")
			}
		}
		// Inspect the authenticated candidate before either peer replaces the route.
		if !meshQUICReady(candidate) {
			return errors.New("QUIC candidate lost packets during confirmation")
		}
		if err := write("mesh-prefer-commit", 0); err != nil {
			return err
		}
		return read("mesh-prefer-committed", 0)
	}
	if err := write("mesh-prefer-ready", 0); err != nil {
		return err
	}
	for seq := 0; seq < 3; seq++ {
		if err := read("mesh-prefer-ping", seq); err != nil {
			return err
		}
		if err := write("mesh-prefer-pong", seq); err != nil {
			return err
		}
	}
	if err := read("mesh-prefer-commit", 0); err != nil {
		return err
	}
	return write("mesh-prefer-committed", 0)
}
func (m *meshNetwork) probePreferred(ctx context.Context, n MeshMember, endpoint string) bool {
	if m.preferenceProbe != nil {
		return m.preferenceProbe(ctx, n, endpoint)
	}
	result := probeMeshEndpoint(ctx, n.ID, endpoint, m.s.cfg.Mesh.TLS, n.Key)
	if !result.OK || result.InfoError != "" || result.VPNNetwork != m.s.cfg.Network.String() {
		return false
	}
	peer, ok := m.s.cfg.Mesh.member(n.ID)
	return ok && (!peer.Pool.IsValid() || result.NodeNetwork == peer.Pool.String())
}
func (m *meshNetwork) watchPreference(ctx context.Context, n MeshMember) {
	p := m.preferenceTiming()
	ticker := time.NewTicker(p.scan)
	defer ticker.Stop()
	var observed *overlayLink
	var candidate string
	var next time.Time
	var trend meshTrend
	var recovery meshReturnGuard
	holds := make(map[string]meshEndpointHold)
	streak, failures := 0, 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		m.mu.Lock()
		current := m.links[n.ID]
		initiator := m.initiators[n.ID]
		cooldown := m.upgradeAfter[n.ID]
		m.mu.Unlock()
		if current == nil || current.conn.Context().Err() != nil || initiator != m.s.cfg.Mesh.ID {
			observed = nil
			streak = 0
			continue
		}
		now := time.Now()
		if current != observed {
			trend = meshTrend{}
		}
		// Once routing has diverted the transfer, idle control samples
		// cannot justify a second, independent protocol migration.
		active, ok := m.route(n.ID)
		if ok && active.link != current {
			trend = meshTrend{}
		}
		degraded := current.adaptive && (!ok || active.link == current) && trend.update(current.transportSample(now))
		if current.adaptive && current.wire == "quic" && (cooldown.IsZero() && now.Sub(current.started) < 45*time.Second && trend.coldLoss() || trend.lossyControlPath() || trend.weakDatagrams()) {
			trend.until = now.Add(30 * time.Second)
			degraded = true
		}
		wasHeld := now.Before(recovery.until)
		emergency := degraded && trend.tcpStalled()
		holdQUIC := current.adaptive && current.wire == "tcp" && recovery.deferReturn(&trend, now, emergency)
		if holdQUIC && !wasHeld {
			m.logLifecycle("preference_hold", n.ID, "outbound", "quic", current, "recent_tcp_retransmissions", recovery.until.Sub(now).Milliseconds())
		}
		endpoint := adaptiveEndpoint(n, current, degraded)
		if current.adaptive && endpoint != "" {
			wire, _, _ := meshEndpoint(endpoint)
			if current.wire == "tcp" && wire == "quic" && !emergency && (holdQUIC || now.Sub(time.Unix(0, current.bulkRecent.Load())) < 6*time.Second || trend.lossyControlPath() || trend.deferQUIC(degraded)) {
				endpoint = ""
			}
		}
		if now.Before(holds[endpoint].until) {
			endpoint = ""
		}
		timing := p
		if cooldown.IsZero() && now.Sub(current.started) < 90*time.Second && current.adaptive && current.wire == "quic" && endpoint != "" && (degraded || coldPair(n.endpoints()) && endpoint == n.endpoints()[0]) {
			timing = p.coldTCP()
		}
		if current != observed || endpoint != candidate {
			observed = current
			candidate = endpoint
			streak = 0
			failures = 0
			next = current.started.Add(timing.settle)
		}
		if endpoint == "" || now.Before(next) || now.Before(cooldown) {
			continue
		}
		probeStarted := time.Now()
		probeOK := m.probePreferred(ctx, n, endpoint)
		if current.adaptive && current.wire == "tcp" && trend.prev.rtt >= 100*time.Millisecond && time.Since(probeStarted) > 8*trend.prev.rtt {
			probeOK = false
		}
		if !probeOK {
			streak = 0
			failures++
			delay := timing.backoff
			for i := 1; i < failures && delay < p.maxBackoff; i++ {
				delay = min(delay*2, p.maxBackoff)
			}
			m.logLifecycle("preference_probe_failed", n.ID, "outbound", current.wire, current, "candidate_unavailable", delay.Milliseconds())
			next = time.Now().Add(delay)
			continue
		}
		failures = 0
		streak++
		m.logLifecycle("preference_probe_passed", n.ID, "outbound", current.wire, current, "candidate_authenticated", 0)
		next = time.Now().Add(timing.successGap)
		if streak < p.successes {
			continue
		}
		streak = 0
		m.mu.Lock()
		same := m.links[n.ID] == current && m.initiators[n.ID] == m.s.cfg.Mesh.ID
		m.mu.Unlock()
		if !same {
			continue
		}
		auth, cancel := context.WithTimeout(ctx, 8*time.Second)
		dial := m.dialTransport
		if dial == nil {
			dial = dialMeshTransport
		}
		m.mu.Lock()
		if m.dialAttempts == nil {
			m.dialAttempts = map[string]uint64{}
		}
		m.dialAttempts[n.ID]++
		m.mu.Unlock()
		m.logLifecycle("preference_candidate_start", n.ID, "outbound", current.wire, current, "stability_checks_passed", 0)
		conn, err := dial(auth, n, endpoint, m.s.cfg.Mesh.TLS, m.s.cfg.Stats)
		cancel()
		if err != nil {
			m.logLifecycle("preference_candidate_failed", n.ID, "outbound", current.wire, current, meshErrorClass(err), timing.backoff.Milliseconds())
			next = time.Now().Add(timing.backoff)
			continue
		}
		if degraded && meshBulkRecovered(trend.prev, current.transportSample(time.Now())) {
			conn.CloseWithError(0, "active link recovered")
			trend = meshTrend{}
			next = time.Now().Add(p.settle)
			continue
		}
		conn.endpoint = endpoint
		var limit time.Duration
		if current.adaptive && trend.prev.rtt > 0 {
			limit = max(80*time.Millisecond, trend.prev.rtt*2+20*time.Millisecond)
		}
		attempt := &meshUpgradeAttempt{failover: emergency, limit: limit, from: current, ready: make(chan bool, 1)}
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.attachPreference(ctx, conn, n, true, attempt) }()
		select {
		case <-ctx.Done():
			return
		case ok := <-attempt.ready:
			if !ok {
				next = time.Now().Add(timing.backoff)
			} else if degraded {
				// Quarantine the impaired endpoint across link replacement. Repeated
				// failed recoveries increase the hold, bounded at ten cooldowns.
				now = time.Now()
				h := holds[current.dialEndpoint].failed(now, p.cooldown)
				holds[current.dialEndpoint] = h
				penalty := h.delay
				m.logLifecycle("preference_hold", n.ID, "outbound", current.wire, current, "sustained_degradation", penalty.Milliseconds())
			}
		}
	}
}
func (m *meshNetwork) upgradeAllowedLocked(old *overlayLink, n MeshMember, wire, initiator, token string) bool {
	return old != nil && old.preference && old.conn.Context().Err() == nil && old.selectionID != "" && old.selectionID == token && m.initiators[n.ID] == initiator && (meshWirePriority(wire) < meshWirePriority(old.wire) || old.adaptive && adaptivePair(wire, old.wire)) && !time.Now().Before(m.upgradeAfter[n.ID])
}
func (m *meshNetwork) closeReplacedLink(ctx context.Context, old *overlayLink, upgraded bool, id, wire string) {
	if old == nil {
		return
	}
	if !upgraded {
		old.noteEnd("duplicate_replaced", nil)
		old.conn.CloseWithError(0, "replaced")
		return
	}
	m.logLifecycle("protocol_switch", id, "", wire, old, "from_"+old.wire, m.preferenceTiming().cooldown.Milliseconds())
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		timer := time.NewTimer(m.preferenceTiming().drain)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		old.noteEnd("protocol_replaced", nil)
		old.conn.CloseWithError(0, "preferred protocol ready")
	}()
}

// Track each endpoint independently. Alternating failures of TCP and QUIC
// must not reset the backoff for the other transport.
type meshEndpointHold struct {
	until time.Time
	delay time.Duration
}

func (h meshEndpointHold) failed(now time.Time, cooldown time.Duration) meshEndpointHold {
	d := 2 * cooldown
	if h.delay > 0 && now.Sub(h.until.Add(-h.delay)) <= 15*cooldown {
		d = min(10*cooldown, 2*h.delay)
	}
	return meshEndpointHold{now.Add(d), d}
}

// Only a TCP-first cold fallback can accelerate probes. Keep the full
// authentication streak, replacement cooldown and failure holds.
func (p meshPreferencePolicy) coldTCP() meshPreferencePolicy {
	p.settle = min(p.settle, 2*time.Second)
	p.successGap = min(p.successGap, time.Second)
	p.backoff = min(p.backoff, 2*time.Second)
	return p
}

// A few clean idle samples must not erase repeated retransmissions on a WAN.
// Keep this timer per neighbor across protocol upgrades, without delaying reconnects.
type meshReturnGuard struct{ until time.Time }

func (g *meshReturnGuard) deferReturn(t *meshTrend, now time.Time, emergency bool) bool {
	if t.prev.rtt < 100*time.Millisecond {
		return false
	}
	var lost, sent uint64
	bins := 0
	for _, d := range t.history {
		lost += d.lost
		sent += d.sent
		if d.lost > 0 {
			bins++
		}
	}
	if bins >= 2 && lost >= 3 && lost*100 >= sent*2 {
		g.until = now.Add(90 * time.Second)
	}
	// Preserve failover for a genuinely stalled TCP transfer.
	return !emergency && now.Before(g.until)
}

func meshQUICReady(q *meshQUICMetrics) bool {
	return q == nil || q.pto.Load() == 0 && q.lost.Load() == 0
}

// "degraded" can remain true for 30s after a lossy interval. Only waive
// the return guard if delivery actually stopped despite retransmissions.
func (t *meshTrend) tcpStalled() bool {
	if t.prev.rtt < 100*time.Millisecond {
		return false
	}
	var retries uint64
	for _, h := range t.history[len(t.history)-3:] {
		if h.at.IsZero() || h.bytes != 0 {
			return false
		}
		retries += h.lost
	}
	return retries >= 2
}

// Small WAN datagrams do not benefit from TCP retransmission. Detect
// sustained loss even when control traffic is too light for bulk thresholds.
func (t *meshTrend) weakDatagrams() bool {
	if t.prev.rtt < 100*time.Millisecond || t.history[0].at.IsZero() {
		return false
	}
	var sent, lost, total uint64
	bins := 0
	for _, h := range t.history {
		sent += h.sent
		lost += h.lost
		total += h.bytes
		if h.lost > 0 {
			bins++
		}
	}
	return total < 256<<10 && bins >= 3 && sent >= 24 && lost >= 4 && lost*100 >= sent*3
}

// A single burst cannot start a migration. Require independent recent
// loss samples, then still authenticate and confirm the candidate.
func (t *meshTrend) coldLoss() bool {
	if t.prev.rtt < 100*time.Millisecond {
		return false
	}
	a, b := t.history[4], t.history[5]
	n := a.sent + b.sent
	return a.lost >= 2 && b.lost >= 2 && n >= 24 && (a.lost+b.lost)*100 >= n*12 && a.bytes+b.bytes < 512<<10
}
