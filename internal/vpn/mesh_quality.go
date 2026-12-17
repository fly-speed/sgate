package vpn

import "time"

// Positive additive weights keep shortest subpaths consistent. An unmeasured
// edge costs the same as a 30 ms link. Never trust an advertised zero cost.
const (
	meshBaseCost    = 30
	meshDefaultCost = 60
	meshMaxCost     = 1000
)

func meshEdgeCost(c int) int {
	if c < meshBaseCost || c > meshMaxCost {
		return meshDefaultCost
	}
	return c
}

type MeshQualitySnapshot struct {
	RTTMS        int `json:"rtt_ms"`
	LossBP       int `json:"loss_bp"`
	QueueMS      int `json:"queue_ms"`
	AvailableKiB int `json:"estimated_available_kib_s"`
	TXKiB        int `json:"tx_kib_s"`
}

func (v MeshQualitySnapshot) score() int {
	// Express congestion as additional milliseconds. Don't mistake an idle
	// congestion window or a handful of control packets for a capacity test.
	pressure := min(60, 2*v.QueueMS)
	if v.AvailableKiB >= 0 && v.TXKiB >= 64 {
		pressure += 60 * 256 / (256 + v.AvailableKiB)
	}
	// Bound the load-dependent component: moving a bulk flow relieves its own queue.
	penalty := min(300, max(0, v.LossBP)/4) + min(60, pressure)
	return min(meshMaxCost, meshBaseCost+10*((v.RTTMS+penalty+5)/10))
}

// Only the lexically smaller peer commits the common cost, using the worse
// direction. Sequence numbers prevent concurrent topology refreshes from
// reverting it. Link replacement starts a new independent sequence.
type meshMetric struct {
	Degraded bool   `json:"degraded,omitempty"`
	Seq      uint64 `json:"seq"`
	Score    int    `json:"score"`
	Cost     int    `json:"cost"`
}
type meshQuality struct {
	stall                   meshStall
	local                   MeshQualitySnapshot
	outgoing, peer          meshMetric
	received, last, changed time.Time
	sent, lost, tx          uint64
	probe                   time.Time
	probeID                 uint64
	probeRTT                time.Duration
	candidate, streak       int
}

func (q *meshQuality) observe(v int, now time.Time) {
	old := meshEdgeCost(q.outgoing.Cost)
	if !q.changed.IsZero() && (now.Sub(q.changed) < 40*time.Second || max(v-old, old-v) < max(15, old/8)) {
		q.streak = 0
		return
	}
	if q.streak == 0 || (v > old) != (q.candidate > old) {
		q.candidate = v
		q.streak = 1
	} else {
		q.candidate = (q.candidate + v) / 2
		q.streak++
	}
	need := 3
	if v < old && !q.changed.IsZero() {
		need = 5
	}
	if q.streak >= need {
		q.outgoing.Cost = q.candidate
		q.changed = now
		q.streak = 0
	}
}

func (q *meshQuality) receive(v *meshMetric, owner bool, now time.Time) {
	if v == nil || v.Seq <= q.peer.Seq || meshEdgeCost(v.Score) != v.Score || meshEdgeCost(v.Cost) != v.Cost {
		return
	}
	q.peer = *v
	q.received = now
	if !owner {
		q.outgoing.Cost = v.Cost
	}
}

// Called under meshNetwork.mu once per refresh, never on the packet path.
func (l *overlayLink) measureQuality(now time.Time, owner bool) {
	q := &l.quality
	prev := q.last
	if prev.IsZero() {
		prev = l.started
	}
	elapsed := now.Sub(prev)
	if elapsed < time.Second {
		return
	}
	tx := l.trafficTX.Load()
	v := MeshQualitySnapshot{AvailableKiB: -1, LossBP: -1, TXKiB: int(float64(tx-q.tx) / elapsed.Seconds() / 1024)}
	q.tx, q.last = tx, now
	if m := l.meshQUIC; m != nil {
		rtt := m.rtt.Load()
		if rtt > 0 {
			v.RTTMS = max(1, int(rtt/1000))
			if cw := m.cwnd.Load(); cw > 0 && v.TXKiB >= 64 {
				v.AvailableKiB = max(0, int(cw*1000000/rtt/1024)-v.TXKiB)
			}
		}
		sent, lost := m.sent.Load(), m.lost.Load()
		if n := sent - q.sent; n >= 64 {
			v.LossBP = int(min(10000, (lost-q.lost)*10000/n))
		}
		q.sent, q.lost = sent, lost
	} else if q.probeRTT > 0 {
		v.RTTMS = max(1, int(q.probeRTT.Milliseconds()))
	}
	if v.RTTMS == 0 {
		v.RTTMS = meshDefaultCost - meshBaseCost
	}
	v.QueueMS = len(l.queue) / 4
	if l.meshTCP != nil {
		for _, lane := range l.meshTCP.streams() {
			depth, wait, _ := lane.queue.state()
			v.QueueMS = max(v.QueueMS, int(wait/1000), depth/4)
		}
	}
	q.local = v
	q.outgoing.Seq++
	q.outgoing.Score = v.score()
	q.outgoing.Cost = meshEdgeCost(q.outgoing.Cost)
	if owner && now.Sub(q.received) < meshTopologyTTL {
		q.observe(max(q.outgoing.Score, q.peer.Score), now)
	} else {
		q.streak = 0
	}
}

func (m *meshNetwork) refreshQuality(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, l := range m.links {
		if !l.multiHop {
			continue
		}
		l.measureQuality(now, m.s.cfg.Mesh.ID < id)
		if l.meshQUIC == nil && l.heartbeat > 0 {
			l.quality.probeID++
			l.quality.probe = now
			_ = l.control(peerMessage{Kind: "mesh-keepalive", ProbeSequence: l.quality.probeID})
		}
	}
}

func (m *meshNetwork) probeQuality(l *overlayLink, msg peerMessage) {
	if msg.ProbeSequence == 0 || !l.multiHop || l.meshQUIC != nil {
		return
	}
	if !msg.ProbeReply {
		_ = l.control(peerMessage{Kind: "mesh-keepalive", ProbeSequence: msg.ProbeSequence, ProbeReply: true})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	q := &l.quality
	if msg.ProbeSequence == q.probeID && !q.probe.IsZero() {
		now := time.Now()
		q.probeRTT = now.Sub(q.probe)
		if q.probeRTT <= 500*time.Millisecond {
			q.stall.tcpReply = now
		} else {
			q.stall.tcpReply = time.Time{}
		}
		q.probe = time.Time{}
	}
}
