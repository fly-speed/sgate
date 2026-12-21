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
