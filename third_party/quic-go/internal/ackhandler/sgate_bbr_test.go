package ackhandler

import (
	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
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

func TestLateLossEvidence(t *testing.T) {
	var e lateLossEvidence
	now := time.Now()
	e.record(0)
	a := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 5}}}
	e.observe(a, now, 200*time.Millisecond)
	if !e.until.IsZero() {
		t.Fatal("no matching ack")
	}
	a.AckRanges[0].Smallest = 0
	e.observe(a, now, 10*time.Millisecond)
	if !e.until.IsZero() {
		t.Fatal("short RTT")
	}
	e.observe(a, now, 200*time.Millisecond)
	if !e.until.Equal(now.Add(800 * time.Millisecond)) {
		t.Fatal("unexpected hold")
	}
	e.observe(a, now.Add(time.Second), 200*time.Millisecond)
	if e.until.After(now.Add(time.Second)) {
		t.Fatal("reused evidence")
	}
}
