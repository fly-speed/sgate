package ackhandler

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"reflect"
	"testing"
	"time"
)

func TestSGATECubicOptInPreservesCongestionResponse(t *testing.T) {
	makeHandler := func(cubic bool) *sentPacketHandler {
		h, _ := NewAckHandler(0, 1200, &utils.RTTStats{}, true, false, protocol.PerspectiveClient, nil, utils.DefaultLogger, RecoveryProfile{UseCubic: cubic})
		return h.(*sentPacketHandler)
	}
	reno, cubic := makeHandler(false), makeHandler(true)
	before := reno.congestion.GetCongestionWindow()
	if cubic.congestion.GetCongestionWindow() != before {
		t.Fatal("initial window changed")
	}
	for _, h := range []*sentPacketHandler{reno, cubic} {
		h.congestion.OnPacketSent(time.Now(), 0, 10, 1200, true)
		h.congestion.OnCongestionEvent(10, 1200, before)
		if after := h.congestion.GetCongestionWindow(); after >= before || after <= 0 {
			t.Fatal("loss did not reduce congestion window", after, before)
		}
	}
	if reflect.ValueOf(cubic.congestion).Elem().FieldByName("reno").Bool() || !reflect.ValueOf(reno.congestion).Elem().FieldByName("reno").Bool() {
		t.Fatal("CUBIC opt-in changed the wrong congestion controller")
	}
}
