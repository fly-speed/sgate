package ackhandler

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"testing"
	"time"
)

func TestMeshPairAck(t *testing.T) {
	for _, mode := range []string{"ordinary", "mixed", "first-stream", "burst", "ce", "gap", "third", "deadline", "piggyback", "timer", "missing"} {
		t.Run(mode, func(t *testing.T) {
			h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
			now := time.Unix(100, 0)
			recv := func(pn protocol.PacketNumber, d time.Duration, datagram bool, ecn protocol.ECN) {
				h.datagramOnly = datagram
				if err := h.ReceivedPacket(pn, ecn, now.Add(d), true); err != nil {
					t.Fatal(err)
				}
			}
			recv(1, 0, true, protocol.ECNNon)
			if h.GetAckFrame(now, true) == nil {
				t.Fatal("first ACK missing")
			}
			now = now.Add(time.Second)
			recv(2, 0, mode != "first-stream" && mode != "ordinary", protocol.ECNNon)
			alarm := h.GetAlarmTimeout()
			d := 8 * time.Millisecond
			if mode == "burst" {
				d = time.Millisecond
			}
			if mode == "deadline" {
				d = h.maxAckDelay - time.Millisecond
			}
			pn := protocol.PacketNumber(3)
			if mode == "gap" || mode == "missing" {
				pn = 4
			}
			ecn := protocol.ECNNon
			if mode == "ce" {
				ecn = protocol.ECNCE
			}
			recv(pn, d, mode != "ordinary" && mode != "mixed", ecn)
			at := now.Add(d)
			switch mode {
			case "timer", "third", "piggyback", "deadline":
				if h.GetAckFrame(at, true) != nil || h.GetAlarmTimeout().After(alarm) {
					t.Fatal("invalid second ACK")
				}
				if mode == "third" {
					recv(4, d+time.Millisecond, true, protocol.ECNNon)
					at = at.Add(time.Millisecond)
				}
				if mode == "deadline" {
					at = alarm
				}
				if mode == "timer" {
					at = at.Add(6 * time.Millisecond)
				}
			}
			if h.GetAckFrame(at, mode != "piggyback") == nil || !h.GetAlarmTimeout().IsZero() {
				t.Fatal("missing ACK or stale alarm")
			}
			if mode == "missing" {
				recv(3, d+time.Millisecond, true, protocol.ECNNon)
				if h.GetAckFrame(at.Add(time.Millisecond), true) == nil {
					t.Fatal("missing gap fill ACK")
				}
			}
		})
	}
}

func TestMeshReverseCadence(t *testing.T) {
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	now := time.Unix(100, 0)
	for i := protocol.PacketNumber(1); i <= 6; i++ {
		now = now.Add(8 * time.Millisecond)
		h.datagramOnly = true
		if err := h.ReceivedPacket(i, protocol.ECNNon, now, true); err != nil {
			t.Fatal(err)
		}
		switch i {
		case 1, 2:
			if h.GetAckFrame(now, false) == nil {
				t.Fatal("no piggyback")
			}
		case 4:
			if h.GetAlarmTimeout() != now.Add(11*time.Millisecond) {
				t.Fatal("no reverse cadence")
			}
			if h.GetAckFrame(now.Add(11*time.Millisecond), true) == nil {
				t.Fatal("no timer ACK")
			}
			now = now.Add(11 * time.Millisecond)
		case 6:
			if h.GetAlarmTimeout() != now.Add(6*time.Millisecond) {
				t.Fatal("stale reverse cadence")
			}
		}
	}
}

func TestMeshClosePair(t *testing.T) {
	for _, mode := range []string{"steady", "pause", "ecn", "gap", "burst", "third", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
			now := time.Unix(100, 0)
			recv := func(pn protocol.PacketNumber, delta time.Duration, ecn protocol.ECN, d bool) {
				now = now.Add(delta)
				h.datagramOnly = d
				if err := h.ReceivedPacket(pn, ecn, now, true); err != nil {
					t.Fatal(err)
				}
			}
			for i := 1; i <= 3; i++ {
				recv(protocol.PacketNumber(i), 8*time.Millisecond, protocol.ECNNon, true)
				if h.GetAckFrame(now, false) == nil {
					t.Fatal("no initial ACK")
				}
			}
			if mode == "pause" {
				now = now.Add(time.Second)
			}
			recv(4, 10*time.Millisecond, protocol.ECNNon, true)
			limit := h.GetAlarmTimeout()
			d := 3 * time.Millisecond
			pn := protocol.PacketNumber(5)
			e := protocol.ECNNon
			if mode == "ecn" {
				e = protocol.ECNCE
			}
			if mode == "gap" {
				pn++
			}
			if mode == "burst" {
				d = time.Millisecond
			}
			recv(pn, d, e, mode != "mixed")
			if mode == "third" {
				recv(6, time.Millisecond, protocol.ECNNon, true)
			}
			if mode == "steady" {
				if h.GetAckFrame(now, true) != nil || h.GetAlarmTimeout().After(limit) || h.GetAckFrame(now.Add(11*time.Millisecond), true) == nil {
					t.Fatal("invalid delay")
				}
			} else if h.GetAckFrame(now, true) == nil {
				t.Fatal("expected immediate ACK")
			}
		})
	}
}
