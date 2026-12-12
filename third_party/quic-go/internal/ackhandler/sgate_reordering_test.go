package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/logging"
)

func TestSGATEReorderingPreservesHandshakeAndRealLossDetection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		threshold uint64
		level     protocol.EncryptionLevel
		immediate int
	}{
		{"default", 0, protocol.Encryption1RTT, 1},
		{"application", 20, protocol.Encryption1RTT, 0},
		{"initial", 20, protocol.EncryptionInitial, 1},
		{"handshake", 20, protocol.EncryptionHandshake, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rtt := &utils.RTTStats{}
			rtt.UpdateRTT(50*time.Millisecond, 0)
			var reasons []logging.PacketLossReason
			tracer := &logging.ConnectionTracer{LostPacket: func(_ logging.EncryptionLevel, _ logging.PacketNumber, reason logging.PacketLossReason) {
				reasons = append(reasons, reason)
			}}
			sender, _ := NewAckHandler(0, 1200, rtt, true, false, protocol.PerspectiveClient, tracer, utils.DefaultLogger, RecoveryProfile{PacketReorderingThreshold: tc.threshold})
			h := sender.(*sentPacketHandler)
			now := time.Now()
			for i := 0; i < 4; i++ {
				pn := h.PopPacketNumber(tc.level)
				h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, tc.level, protocol.ECNNon, 1200, false, false)
			}
			h.getPacketNumberSpace(tc.level).largestAcked = 3
			h.detectLostPackets(now.Add(5*time.Millisecond), tc.level)
			if len(reasons) != tc.immediate {
				t.Fatalf("short reordering declared %d losses, want %d", len(reasons), tc.immediate)
			}
			for _, reason := range reasons {
				if reason != logging.PacketLossReorderingThreshold {
					t.Fatal("unexpected time loss")
				}
			}
			reasons = nil
			h.detectLostPackets(now.Add(time.Second), tc.level)
			if len(reasons) != 4-tc.immediate {
				t.Fatalf("real loss not recovered: %v", reasons)
			}
			for _, reason := range reasons {
				if reason != logging.PacketLossTimeThreshold {
					t.Fatal("real loss not detected by timer")
				}
			}
		})
	}
}
