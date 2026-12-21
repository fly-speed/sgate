package congestion

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"testing"
	"time"
)

func TestBBRModel(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	now := time.Unix(100, 0)
	var pn protocol.PacketNumber
	round := func() {
		pn++
		b.OnPacketSent(now, 1200, pn, 1200, true)
		now = now.Add(100 * time.Millisecond)
		b.OnPacketAcked(pn, 1200, 1200, now)
	}
	for range 5 {
		round()
	}
	if b.mode != probeBW || b.bw != 12000 || b.minRTT != 100*time.Millisecond {
		t.Fatalf("mode %d bandwidth %v minRTT %v", b.mode, b.bw, b.minRTT)
	}
	for range 96 {
		round()
	}
	if b.mode != probeRTT || b.cwnd != 4800 {
		t.Fatal("missing ProbeRTT", b.mode)
	}
	for range 4 {
		round()
	}
	if b.mode != probeBW {
		t.Fatal("stuck in ProbeRTT")
	}
	b.OnCongestionEvent(pn, 1200, b.cwnd)
	if !b.InRecovery() || !b.CanSend(0) {
		t.Fatal("recovery")
	}
	round()
	if b.InRecovery() {
		t.Fatal("recovery did not end")
	}
	b.OnRetransmissionTimeout(true)
	if !b.InSlowStart() || b.bw != 0 || b.cwnd != 4800 {
		t.Fatal("timeout")
	}
}
func TestBBRDelivery(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	now := time.Now()
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketSent(now, 1200*protocol.ByteCount(pn), pn, 1200, true)
	}
	if b.HasPacingBudget(now) || !b.TimeUntilSend(0).After(now) {
		t.Fatal("unbounded burst")
	}
	b.OnCongestionEvent(5, 1200, 12000)
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketAcked(pn, 1200, 12000, now.Add(100*time.Millisecond))
	}
	if b.delivered != 10800 || b.bw != 108000 || len(b.marks) != 0 {
		t.Fatalf("delivery %v rate %v", b.delivered, b.bw)
	}
}

func TestBBRRecoveryBounds(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	now := time.Now()
	initial := b.cwnd
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketSent(now, 12000, pn, 1200, true)
	}
	b.OnCongestionEvent(1, 1200, 12000)
	if b.cwnd != initial || !b.InRecovery() {
		t.Fatal("isolated loss collapsed model window")
	}
	b.OnPacketAcked(2, 1200, 12000, now.Add(time.Millisecond*180))
	if b.cwnd <= initial {
		t.Fatal("startup frozen by loss")
	}
	b.OnCongestionEvent(3, 0, 12000)
	if b.cwnd != 10500 || !b.constrained {
		t.Fatal("ECN must constrain flight even during recovery")
	}
	b.OnCongestionEvent(4, 1200, 12000)
	if b.cwnd != 10500 {
		t.Fatal("multiple cuts in one flight")
	}
	b.OnRetransmissionTimeout(true)
	if b.constrained || b.loss != 0 || b.lost != 0 || b.acked != 0 {
		t.Fatal("stale recovery state")
	}
}

func TestBBRBatchPacing(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	b.mode, b.pacing = probeBW, 1200000
	now := time.Now()
	for i := range 10 {
		b.OnPacketSent(now, 12000, protocol.PacketNumber(i), 1200, true)
	}
	b.OnPacketSent(now.Add(time.Millisecond), 0, 11, 80, false)
	deadline := b.TimeUntilSend(0)
	if deadline.Sub(now) != 4*time.Millisecond || b.HasPacingBudget(deadline.Add(-time.Nanosecond)) {
		t.Fatal("early wake", deadline.Sub(now))
	}
	for i := range 4 {
		if !b.HasPacingBudget(deadline) {
			t.Fatal("lost batch credit", i)
		}
		b.OnPacketSent(deadline, 12000, protocol.PacketNumber(i+12), 1200, true)
	}
	if b.HasPacingBudget(deadline) {
		t.Fatal("burst over budget")
	}
}

func TestBBRIdleControlTraffic(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	now := time.Now()
	pulse := func(pn protocol.PacketNumber) {
		b.OnPacketSent(now, 130, pn, 130, true)
		b.OnPacketAcked(pn, 130, 130, now.Add(165*time.Millisecond))
		now = now.Add(time.Second)
	}
	for i := range 20 {
		pulse(protocol.PacketNumber(i))
	}
	if !b.InSlowStart() || b.cwnd != initialCongestionWindow*1200 {
		t.Fatal("heartbeat consumed startup")
	}
	b.mode = probeBW
	b.minRTT = 165 * time.Millisecond
	b.bw = 1e6
	b.rates[0] = b.bw
	b.pacing = 1e6
	for i := range 20 {
		pulse(protocol.PacketNumber(i + 20))
	}
	if b.bw != 1e6 || b.pacing != 1e6 || b.round != 0 {
		t.Fatal("heartbeat displaced delivery samples")
	}
}

func TestBBRLongLivedWAN(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	now := time.Now()
	for i := range 15 {
		pn := protocol.PacketNumber(i)
		b.OnPacketSent(now, 1200, pn, 1200, true)
		b.OnPacketAcked(pn, 1200, 1200, now.Add(180*time.Millisecond))
		now = now.Add(time.Second)
	}
	if b.mode != probeBW {
		t.Fatal("expected low-rate steady state")
	}
	b.OnPacketSent(now, b.cwnd, 17, 1200, true)
	if !b.InSlowStart() {
		t.Fatal("bulk did not re-probe")
	}
	b.mode = probeBW
	b.OnPacketSent(now.Add(3*time.Second), b.cwnd, 18, 1200, true)
	if b.InSlowStart() {
		t.Fatal("probe oscillation")
	}
	b.constrained = true
	b.OnPacketSent(now.Add(15*time.Second), b.cwnd, 19, 1200, true)
	if b.InSlowStart() {
		t.Fatal("bypassed congestion")
	}
}

func TestBBRWarmFlightCap(t *testing.T) {
	now := time.Now()
	for _, kind := range []string{"recent", "expired", "ecn", "recovery", "timeout"} {
		t.Run(kind, func(t *testing.T) {
			b := NewBBRSender(&utils.RTTStats{}, 1200)
			b.mode, b.minRTT, b.cwnd, b.pacing, b.bw = probeBW, 180*time.Millisecond, 4800, 12000, 12000
			b.lastBulk, b.lastDelivery, b.deliveryRate = now.Add(-50*time.Second), now.Add(-50*time.Second), 8e6
			switch kind {
			case "expired":
				b.lastDelivery = now.Add(-3 * time.Minute)
			case "ecn":
				b.constrained = true
			case "recovery":
				b.recovery = true
			case "timeout":
				b.OnRetransmissionTimeout(true)
				requireEmpty := b.lastDelivery.IsZero() && b.deliveryRate == 0
				if !requireEmpty {
					t.Fatal("stale cache")
				}
				return
			}
			b.OnPacketSent(now, 4800, 42, 1200, true)
			if kind == "recent" {
				if b.cwnd != initialCongestionWindow*b.mtu || b.pacing > 2*float64(b.cwnd)/b.minRTT.Seconds() || !b.InSlowStart() {
					t.Fatalf("window %d pace %f", b.cwnd, b.pacing)
				}
			} else if b.cwnd != 4800 {
				t.Fatal("unsafe restart")
			}
		})
	}
}

func TestBBRTraceStops(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	b.trace = &bbrTrace{}
	b.sample(traceUntil.Add(time.Second), 0, "ack")
	if b.trace != nil {
		t.Fatal("expired tracer still active")
	}
}

func TestBBRBusyWANProbe(t *testing.T) {
	now := time.Now()
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	b.rtt.UpdateRTT(180*time.Millisecond, 0)
	b.mode = probeBW
	b.cwnd = 300000
	b.bw = 1600000
	b.minRTT = 180 * time.Millisecond
	b.lastDelivery = now
	b.deliveryRate = 600000
	if got := b.probeBudget(now); got != 54000 {
		t.Fatal(got)
	}
	b.deliveryRate = b.bw
	if b.probeBudget(now) != 64*b.mtu || b.probeBudget(now.Add(time.Second)) != 4*b.mtu {
		t.Fatal("cap or stale rate")
	}
	b.constrained = true
	if b.probeBudget(now) != 4*b.mtu {
		t.Fatal("congestion")
	}
	b.mode = probeRTT
	b.probeWindow = 64 * b.mtu
	b.OnCongestionEvent(1, 0, 100000)
	if b.probeWindow != 4*b.mtu || b.cwnd != 4*b.mtu {
		t.Fatal("ECN during probe")
	}
}

func TestBBRRecoveryBatchCredit(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	b.pace.budgetAtLastSent = 0
	b.mode, b.minRTT, b.recovery, b.pacing = probeBW, 180*time.Millisecond, true, 1200000
	if b.budgetTarget() != 8*b.mtu {
		t.Fatal("random loss fragmented the burst")
	}
	b.constrained = true
	if b.budgetTarget() != 4*b.mtu {
		t.Fatal("congestion should shorten the batch")
	}
}

func TestBBRRecoveryWANGain(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		phase      int
		loss, want float64
		cut        bool
	}{
		{0, .10, 1.125 / .90, false}, {1, .10, .875 / .90, false}, {0, .10, 1.25, true}, {0, .17, 1.25, false},
	} {
		b := NewBBRSender(&utils.RTTStats{}, 1200)
		b.rtt.UpdateRTT(180*time.Millisecond, 0)
		b.mode, b.minRTT, b.phaseAt = probeBW, 180*time.Millisecond, now
		b.phase, b.loss, b.bw = tc.phase, tc.loss, 1000000
		b.OnPacketSent(now, 20000, 1, 1200, true)
		b.recovery, b.cut, b.constrained, b.roundEnd = true, 1, tc.cut, 5000
		b.OnPacketAcked(1, 1200, 20000, now.Add(time.Millisecond))
		if got := b.pacing / b.bw; got < tc.want-.0001 || got > tc.want+.0001 {
			t.Fatalf("%+v got %v", tc, got)
		}
	}
}

func TestBBRWANStartupBound(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		rtt       time.Duration
		wantDrain bool
	}{{180 * time.Millisecond, false}, {250 * time.Millisecond, true}} {
		b := NewBBRSender(&utils.RTTStats{}, 1200)
		b.minRTT = 180 * time.Millisecond
		b.rtt.UpdateRTT(tc.rtt, 0)
		b.cwnd = 500000
		b.bw = 1000000
		b.rates[6] = b.bw
		b.pacing = 6000000
		b.OnPacketSent(now, 400000, 1, 1200, true)
		b.OnPacketAcked(1, 1200, 400000, now.Add(tc.rtt))
		if b.cwnd > 364000 || b.pacing > 1850001 || (b.mode == drain) != tc.wantDrain {
			t.Fatalf("rtt=%s cwnd=%d pace=%f mode=%d", tc.rtt, b.cwnd, b.pacing, b.mode)
		}
	}
}

func TestBBRStartupPacingBatch(t *testing.T) {
	b := NewBBRSender(&utils.RTTStats{}, 1200)
	b.minRTT = 180 * time.Millisecond
	b.pacing = 2000000
	if b.budgetTarget() != 6*b.mtu {
		t.Fatal("WAN startup batch")
	}
	b.constrained = true
	if b.budgetTarget() != b.mtu {
		t.Fatal("constrained")
	}
	b.constrained = false
	b.minRTT = 10 * time.Millisecond
	if b.budgetTarget() != b.mtu {
		t.Fatal("LAN")
	}
}

func TestWANQueueGain(t *testing.T) {
	for _, tc := range []struct {
		rtt  time.Duration
		want float64
	}{{180, 1.2}, {207, 1.092}, {225, .98}, {240, .98}} {
		b := NewBBRSender(&utils.RTTStats{}, 1200)
		b.rtt.UpdateRTT(tc.rtt*time.Millisecond, 0)
		b.mode, b.minRTT, b.loss = probeBW, 180*time.Millisecond, .10
		if got := b.queueGain(1.2); got < tc.want-.00001 || got > tc.want+.00001 || b.queueGain(.75) != .75 {
			t.Fatal(tc, got)
		}
		b.mode = startup
		if b.queueGain(1.85) != 1.85 {
			t.Fatal("startup")
		}
	}
}
