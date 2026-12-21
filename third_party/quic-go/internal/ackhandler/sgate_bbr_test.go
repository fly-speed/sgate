package ackhandler

import (
	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"testing"
	"time"
)

func TestSGATEBBRMigration(t *testing.T) {
	h, _ := NewAckHandler(0, 1200, &utils.RTTStats{}, true, false, protocol.PerspectiveClient, nil, utils.DefaultLogger, RecoveryProfile{UseBBR: true})
	s := h.(*sentPacketHandler)
	before := s.congestion
	s.MigratedPath(time.Now(), 1250)
	if _, ok := s.congestion.(*congestion.BBRSender); !ok || s.congestion == before {
		t.Fatal("stale model or wrong controller")
	}
}
