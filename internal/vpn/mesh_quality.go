package vpn

import (
	"log"
	"time"
)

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
	Lossy    bool   `json:"lossy,omitempty"`
	Degraded bool   `json:"degraded,omitempty"`
	Seq      uint64 `json:"seq"`
	Score    int    `json:"score"`
	Cost     int    `json:"cost"`
}
type meshQuality struct {
	cleanBulkUntil              time.Time
	host                        meshHostPolicy
	sparse                      meshSparseWindow
	handoverUntil               time.Time
	provenUntil                 time.Time
	provenScore                 int
	stall                       meshStall
	tcp                         meshSample
	bulkSocket                  *recordConnection
	bulkSample                  meshSample
	bulkDeep                    bool
	bulkLow                     int
	reportedFull, reportedWrite uint64
	rx                          uint64
	fastUntil                   time.Time
	local                       MeshQualitySnapshot
	outgoing, peer              meshMetric
	received, last, changed     time.Time
	sent, lost, tx              uint64
	probe                       time.Time
	probeID                     uint64
	probeRTT                    time.Duration
	candidate, streak           int
	confirmedRise               int
	wanSpike                    int
}

func (q *meshQuality) observe(v int, now time.Time) {
	old := meshEdgeCost(q.outgoing.Cost)
	// Keep the common edge cost through the new transport's sampling
	// warmup. Failure and withdrawal are handled separately by edgeCost.
	// A failed transport can leave a grossly inflated cost behind.
	// Accept corroborated recovery without freezing that detour for 40s.
	// Still require the usual consecutive samples, never a placeholder.
	recovered := q.tcp.rtt >= 100*time.Millisecond && q.peer.Score >= 130 && v >= 130 &&
		(old >= 400 && v*3 <= old*2 || now.Before(q.provenUntil) && old-v >= 30)
	if now.Before(q.handoverUntil) && v < old && !recovered {
		q.streak = 0
		return
	}
	if !q.changed.IsZero() && !(recovered && v < old) && (now.Sub(q.changed) < 40*time.Second || max(v-old, old-v) < max(15, old/8)) {
		q.streak = 0
		return
	}
	if q.streak == 0 || (v > old) != (q.candidate > old) {
		q.candidate = v
		q.confirmedRise = v
		q.streak = 1
	} else {
		q.confirmedRise = min(q.confirmedRise, v)
		q.candidate = (q.candidate + v) / 2
		q.streak++
	}
	need := 3
	if v < old && !q.changed.IsZero() && !recovered {
		need = 5
	}
	if q.streak >= need {
		q.outgoing.Cost = q.candidate
		// A single large delay at the end of three modest rises must not
		// lock in an unconfirmed detour for the entire cooldown.
		// Startup TCP_INFO includes handshake retransmissions. Require
		// the first cost rise to be supported by all three samples too.
		if v > old && (now.Before(q.fastUntil) || !q.tcp.at.IsZero() && (q.changed.IsZero() || q.tcp.rtt >= 100*time.Millisecond)) {
			q.outgoing.Cost = q.confirmedRise
		}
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
	sparse := -1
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
		if l.adaptive && sent >= q.sent && lost >= q.lost {
			sparse = q.sparse.sample(now, sent-q.sent, lost-q.lost)
		}
		if m.bbr.Load() && l.meshTCP != nil && l.wire == "quic" {
			q.host.observeQUIC(v.RTTMS, v.LossBP)
		}
		q.sent, q.lost = sent, lost
	} else if q.probeRTT > 0 {
		v.RTTMS = max(1, int(q.probeRTT.Milliseconds()))
	}
	if l.adaptive && l.wire == "tcp" {
		// The heartbeat shares the record stream with bulk traffic. Kernel
		// RTT avoids mistaking local buffering for a longer physical path.
		s := meshTCPSample(l.conn, now)
		if s.rtt > 0 {
			v.RTTMS = max(1, int(s.rtt.Milliseconds()))
			if !q.tcp.at.IsZero() && s.sent >= q.tcp.sent+64 && s.lost >= q.tcp.lost {
				v.LossBP = int(min(10000, (s.lost-q.tcp.lost)*10000/(s.sent-q.tcp.sent)))
			}
		}
		if !q.tcp.at.IsZero() && s.sent >= q.tcp.sent && s.lost >= q.tcp.lost {
			sparse = q.sparse.sample(now, s.sent-q.tcp.sent, s.lost-q.tcp.lost)
		}
		if l.preferDirect && !q.tcp.at.IsZero() && s.bytes > q.tcp.bytes {
			l.sideProgress.Add(1)
		}
		q.tcp = s
		// After splitting the stream, control retransmits no longer measure
		// the download. Use a full interval on the same data socket only.
		data := l.activeBulk()
		var sample meshSample
		if data != nil {
			sample = meshTCPSample(data, now)
		}
		prev := q.bulkSample
		if loss, ok := q.bulkLoss(data, sample); ok {
			q.noteBulkDelivery(prev, sample, loss)
			// Only the separately authenticated data socket is adjustable.
			// A slow stream cannot drain a large buffer in a useful time.
			// Keep outstanding bytes through several RTOs on a lossy WAN.
			// A new socket starts with the normal blackhole budget.
			lossy := sample.rtt >= 100*time.Millisecond && (loss >= 500 || data.bulkLossy.Load() && loss >= 200)
			if data.bulkLossy.Swap(lossy) != lossy {
				meshBulkTimeout(data.raw, lossy, l.preferDirect)
			}
			deep := meshBulkHeadroom(q.bulkDeep, loss, sample.rtt, v.TXKiB)
			q.bulkDeep = deep
			low := meshBulkBudget(deep, lossy, prev, sample)
			if low != q.bulkLow && setTCPNotSentLowat(data.raw, low) == nil {
				q.bulkLow = low
			}
			// Dense loss-free delivery supersedes a sparse control estimate.
			if sample.rtt >= 100*time.Millisecond && loss < 50 && v.TXKiB >= 2048 && q.host.window >= 192 {
				q.host.good = max(q.host.good, 3)
			}
			v.LossBP = loss
			sparse = -1
		}
	}
	if v.RTTMS == 0 {
		v.RTTMS = meshDefaultCost - meshBaseCost
	}
	v.QueueMS = len(l.queue) / 4
	if l.meshTCP != nil {
		for _, lane := range l.meshTCP.streams() {
			if l.meshQUIC != nil && l.meshQUIC.bbr.Load() {
				lane.queue.wanPressure.Store(q.host.innerCubic)
			}
			depth, wait, _ := lane.queue.state()
			v.QueueMS = max(v.QueueMS, int(wait/1000), depth/4)
		}
	}
	q.local = v
	if l.adaptive && l.wire == "tcp" {
		q.host.observe(v.RTTMS, q.hostLoss(now, max(v.LossBP, sparse)), now)
	}
	if v.RTTMS >= 100 && sparse >= 0 {
		v.LossBP = sparse
		// Sparse keepalive loss can be counted in four overlapping windows.
		// On a responsive, idle split TCP link don't price it like sustained
		// payload loss. Keep a penalty, and never discount an alarm.
		if l.wire == "tcp" && q.bulkSocket != nil && v.TXKiB < 64 && l.trafficRX.Load()-q.rx < uint64(elapsed.Seconds()*65536) && v.QueueMS < 20 && v.RTTMS < 400 && !q.peer.Degraded && !q.outgoing.Degraded && now.Sub(q.stall.tcpReply) <= 6*time.Second {
			v.LossBP = min(v.LossBP, 80)
		}
	}
	q.outgoing.Lossy = q.host.window >= 192
	q.outgoing.Seq++
	q.outgoing.Score = v.score()
	if l.adaptive && (l.wire == "tcp" || l.wire == "quic") {
		rx := l.trafficRX.Load()
		rate := max(v.TXKiB, int(float64(rx-q.rx)/elapsed.Seconds()/1024))
		q.rx = rx
		if l.wire == "tcp" {
			// Retransmissions have already been repaired by TCP. With proven
			// delivery, bound their penalty so a slow relay cannot displace a
			// fast direct link just because its counter includes retransmits.
			// Retain raw telemetry in q.local. Stalls still override edgeCost.
			v = q.tcpRouteSample(v, rate, now)
		}
		q.outgoing.Score = q.capacityScore(v, rate, now)
		if l.wire == "tcp" {
			q.outgoing.Score = q.tcpStartupScore(v, q.outgoing.Score, rate, now)
			// Repaired throughput can mask persistent retransmissions. Don't
			// sell a lossy WAN as cheaper than its propagation cost.
			if q.host.window >= 192 {
				q.outgoing.Score = q.wanDeliveryScore(q.outgoing.Score, rate, now)
			}
		}
	}
	q.outgoing.Cost = meshEdgeCost(q.outgoing.Cost)
	if owner && now.Sub(q.received) < meshTopologyTTL {
		score := max(q.outgoing.Score, q.peer.Score)
		// A temporary QUIC fallback advertises the same edge while the
		// preferred TCP transport is being authenticated. Avoid committing
		// a noisy initial price for a whole cooldown on either transport.
		if (l.wire == "tcp" || l.adaptive && l.wire == "quic" && now.Sub(q.received) < 10*time.Second) && now.Sub(l.started) < 30*time.Second {
			if q.deferInitialRise(score) {
				q.wanSpike = 0
				q.streak = 0
				return
			}
			if l.wire == "tcp" && l.adaptive && now.Sub(q.received) < 10*time.Second {
				score = q.warmScore(score, now)
			}
		}
		if l.adaptive && l.wire == "tcp" {
			if q.deferTCPSpike(score, now) {
				q.streak = 0
				return
			}
			score = q.responsiveTCPScore(score, now)
			if q.host.window >= 192 || q.peer.Lossy {
				score = max(score, q.outgoing.Score, q.peer.Score)
			}
		}
		q.observe(score, now)
	} else {
		q.streak = 0
	}
}

func (m *meshNetwork) refreshQuality(now time.Time) {
	type pressure struct {
		id                        string
		peak, full, drops, clamps uint64
		depth, limit, low, loss   int
	}
	var events []pressure
	m.mu.Lock()
	for id, l := range m.links {
		if !l.multiHop {
			continue
		}
		l.measureQuality(now, m.s.cfg.Mesh.ID < id)
		if l.bulkCapable {
			q := &l.quality
			// A short loss burst on a fast WAN must not cut its BDP.
			// Keep the previous decision through sparse socket replacements.
			if q.bulkSample.rtt >= 100*time.Millisecond && q.local.LossBP >= 0 {
				l.bulkImpaired.Store(meshPressureNeeded(l.bulkImpaired.Load(), q.local.LossBP, q.local.TXKiB))
			}
			clamps := l.bulkClamps.Swap(0)
			peak, full, drops := l.bulkQueuePeak.Swap(0), l.queueOverflows.Load(), l.bulkWriteDrops.Load()
			if clamps > 0 || peak >= 6*queueSize || full != q.reportedFull || drops != q.reportedWrite {
				events = append(events, pressure{id, peak, full - q.reportedFull, drops - q.reportedWrite, clamps, len(l.queue), l.bulkLimit(), q.bulkLow, q.local.LossBP})
				q.reportedFull, q.reportedWrite = full, drops
			}
		}
		if l.meshQUIC == nil && l.heartbeat > 0 {
			l.quality.probeID++
			l.quality.probe = now
			_ = l.control(peerMessage{Kind: "mesh-keepalive", ProbeSequence: l.quality.probeID})
		}
	}
	m.mu.Unlock()
	for _, e := range events {
		log.Printf("mesh bulk queue peer=%q peak=%d full_delta=%d write_drop_delta=%d depth=%d limit=%d lowat=%d loss_bp=%d clamps=%d", e.id, e.peak, e.full, e.drops, e.depth, e.limit, e.low, e.loss, e.clamps)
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

// Remember demonstrated capacity across idle intervals. Apply the bounded
// credit before the common cost owner commits it, never per destination.
func (q *meshQuality) capacityScore(v MeshQualitySnapshot, rate int, now time.Time) int {
	score := v.score()
	if v.LossBP >= 200 || v.QueueMS >= 20 {
		q.fastUntil = time.Time{}
	} else if rate >= 1024 {
		q.fastUntil = now.Add(5 * time.Minute)
	}
	if now.Before(q.fastUntil) {
		score -= min(50, v.RTTMS/4)
	}
	return max(meshBaseCost, score)
}

func (q *meshQuality) tcpRouteSample(v MeshQualitySnapshot, rate int, now time.Time) MeshQualitySnapshot {
	if v.QueueMS < 20 && v.LossBP >= 0 && (rate >= 1024 || now.Before(q.fastUntil) && rate >= 512 || now.Before(q.provenUntil) && rate >= 256 && v.RTTMS < 400) {
		v.LossBP = min(v.LossBP, 40)
	}
	return v
}

// Preserve a recently demonstrated route through short public loss bursts.
// Each low-throughput sample consumes the grace period, even if the socket
// remains connected. A withdrawal or explicit stall still wins immediately.
func (q *meshQuality) tcpStartupScore(v MeshQualitySnapshot, score, rate int, now time.Time) int {
	if v.QueueMS >= 20 || v.RTTMS >= 500 {
		q.provenUntil = time.Time{}
		return score
	}
	if rate >= 1024 && v.RTTMS >= 100 {
		if !now.Before(q.provenUntil) || score < q.provenScore {
			q.provenScore = score
		}
		q.provenUntil = now.Add(30 * time.Second)
	}
	if now.Before(q.provenUntil) {
		return min(score, q.provenScore+20)
	}
	return score
}

// A transport upgrade changes the session, not the geographic distance.
// Do not advertise an unmeasured cheap shortcut during reconvergence.
// New samples can replace this seed without waiting out a cost cooldown.
func (q *meshQuality) inheritCost(old *meshQuality) {
	if c := meshEdgeCost(old.outgoing.Cost); c > meshDefaultCost && c < meshMaxCost {
		q.outgoing.Cost = c
		if c >= 130 {
			q.handoverUntil = time.Now().Add(40 * time.Second)
		}
	}
}

// A single loss episode can inflate several successive TCP_INFO samples.
// Require two additional intervals before committing a severe cost jump
// on a responsive WAN socket. Never suppress a withdrawal or stall alarm.
func (q *meshQuality) deferTCPSpike(score int, now time.Time) bool {
	old := meshEdgeCost(q.outgoing.Cost)
	if score < 400 || score-old < 120 || q.tcp.rtt < 100*time.Millisecond ||
		q.local.RTTMS >= 500 || q.local.QueueMS >= 20 || q.peer.Degraded || q.outgoing.Degraded ||
		q.stall.tcpReply.IsZero() || now.Sub(q.stall.tcpReply) > 6*time.Second {
		q.wanSpike = 0
		return false
	}
	if q.wanSpike >= 2 {
		return false
	}
	q.wanSpike++
	return true
}

// Apply a small, bounded credit at the common cost owner, never locally
// per destination. Do not stack it with the measured capacity discount.
// A healthy long-haul socket shouldn't be displaced by a few ms of jitter.
func (q *meshQuality) responsiveTCPScore(score int, now time.Time) int {
	v := q.local
	if q.tcp.rtt < 100*time.Millisecond || v.RTTMS >= 400 || v.QueueMS >= 20 ||
		v.LossBP >= 200 || q.outgoing.Degraded || q.peer.Degraded ||
		now.Sub(q.received) > 10*time.Second || now.Sub(q.stall.tcpReply) > 6*time.Second ||
		q.peer.Score < 130 || score > v.RTTMS+60 {
		return score
	}
	return min(score, max(v.RTTMS+10, score-25))
}

// Rebinding resets TCP_INFO counters even if the new socket has already
// sent more data than its predecessor by the next topology refresh.
func (q *meshQuality) bulkLoss(data *recordConnection, s meshSample) (int, bool) {
	old, prev := q.bulkSocket, q.bulkSample
	q.bulkSocket, q.bulkSample = data, s
	if data != old {
		q.cleanBulkUntil = time.Time{}
		q.bulkDeep = false
		q.bulkLow = meshBulkLow
	}
	if data == nil || old != data || prev.at.IsZero() || !s.at.After(prev.at) || s.sent < prev.sent+64 || s.lost < prev.lost {
		return 0, false
	}
	return int(min(10000, (s.lost-prev.lost)*10000/(s.sent-prev.sent))), true
}

// Price repaired WAN loss by delivery, without converting every control
// retransmit into hundreds of milliseconds of extra propagation delay.
// Slow active paths, stalled queues and missed replies retain full cost.
func (q *meshQuality) wanDeliveryScore(score, rate int, now time.Time) int {
	v := q.local
	base := meshBaseCost + min(400, v.RTTMS)
	score = max(score, base)
	if v.RTTMS < 100 || v.RTTMS >= 400 || v.QueueMS >= 20 || q.bulkSocket == nil ||
		q.outgoing.Degraded || q.peer.Degraded || now.Sub(q.stall.tcpReply) > 6*time.Second {
		return score
	}
	if rate >= 128 || (rate < 64 && v.LossBP < 0) {
		return min(score, base+15)
	}
	return score
}

// An idle control socket may use another public path. Don't force the
// next inner flow onto CUBIC on control loss alone after a clean transfer.
// Never mask a new payload loss sample, a rebind or a route alarm.
func (q *meshQuality) noteBulkDelivery(prev, s meshSample, loss int) {
	if loss >= 50 {
		q.cleanBulkUntil = time.Time{}
	} else if s.bytes >= prev.bytes && s.bytes-prev.bytes >= 1<<20 && s.rtt >= 100*time.Millisecond {
		q.cleanBulkUntil = s.at.Add(90 * time.Second)
	}
}
func (q *meshQuality) hostLoss(now time.Time, loss int) int {
	if now.Before(q.cleanBulkUntil) && !q.peer.Degraded && !q.outgoing.Degraded {
		return 0
	}
	return loss
}

func meshPressureNeeded(active bool, lossBP, rateKiB int) bool {
	return rateKiB < 2048 && (lossBP >= 1000 || active && lossBP >= 500)
}
