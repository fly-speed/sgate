package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestPeerFastFailover(t *testing.T) {
	m := new(peerClient)
	p := &directPeer{route: &peerRoute{}, link: &overlayLink{probes: make(chan []byte, 1)}}
	start := time.Now()
	tick := func(ms int) uint64 {
		m.heartbeat(p, start.Add(time.Duration(ms)*time.Millisecond))
		select {
		case b := <-p.link.probes:
			return binary.BigEndian.Uint64(b[2:])
		default:
			return 0
		}
	}
	expect := func(relay bool) {
		t.Helper()
		if p.route.useRelay.Load() != relay || p.route.tcpUseRelay.Load() != relay {
			t.Fatalf("expected both relay=%v", relay)
		}
	}
	h := &p.quality.health
	tick(0)
	tick(400)
	h.reply(tick(800), start.Add(810*time.Millisecond))
	tick(1200)
	tick(1600)
	old := tick(2000)
	expect(false)
	tick(2200)
	expect(true)
	h.reply(old, start.Add(2250*time.Millisecond))
	a := tick(2400)
	h.reply(a, start.Add(2410*time.Millisecond))
	h.reply(a, start.Add(2420*time.Millisecond))
	expect(true)
	b := tick(2800)
	expect(true)
	h.reply(b, start.Add(2810*time.Millisecond))
	tick(3000)
	expect(false)
	p.quality.useRelay = true
	tick(3200)
	if !p.route.useRelay.Load() || p.route.tcpUseRelay.Load() {
		t.Fatal("lost independent TCP policy")
	}
}
