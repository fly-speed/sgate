package vpn

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPrewarmBeforeFirstPacket(t *testing.T) {
	for _, mode := range []string{"local", "mesh"} {
		t.Run(mode, func(t *testing.T) {
			var a, b Config
			if mode == "mesh" {
				_, cfg, _ := meshFixture(t, 2, true)
				a, b = cfg[0], cfg[1]
			} else {
				_, a = udpPeerFixture(t)
				b = a
				b.Stats = &Stats{}
				b.ClientIP = netip.MustParseAddr("10.77.0.3")
			}
			startClient(t, a)
			startClient(t, b)
			awaitICE(t, "direct without ping or payload", func() bool { return a.Stats.Snapshot().DirectActive == 1 && b.Stats.Snapshot().DirectActive == 1 })
		})
	}
}

func TestPrewarmOnlyObservedAddress(t *testing.T) {
	a := peerDescriptor{Candidates: []string{"192.0.2.1:123", "192.168.1.2:345"}}
	b := peerDescriptor{Candidates: []string{"192.0.2.2:123", "192.168.1.2:345"}}
	if samePeerExit(a, b) || samePeerExit(a, peerDescriptor{}) {
		t.Fatal("unrelated exits matched")
	}
	b.Candidates[0] = "192.0.2.1:222"
	if !samePeerExit(a, b) {
		t.Fatal("different NAT ports rejected")
	}
}

func TestDirectHandshakeRetryUsesRelay(t *testing.T) {
	m := &peerClient{ctx: context.Background(), c: Config{Network: netip.MustParsePrefix("10.77.0.0/24"), MTU: 1280, Stats: &Stats{}}, peers: map[netip.Addr]*directPeer{}}
	dst := netip.MustParseAddr("10.77.0.3")
	p := ipPacket("10.77.0.2", dst.String(), 52)
	p[6], p[7] = 0, 0
	p[9], p[32], p[33] = 6, 0x80, 2
	if m.send(p) {
		t.Fatal("cold SYN must use VPN")
	}
	r := m.peers[dst].route
	expiry := time.Now().Add(time.Minute)
	r.lease.Store(&expiry)
	l := &overlayLink{ctx: context.Background(), queue: make(chan *overlayPacket, 4), stats: &Stats{}}
	r.link.Store(l)
	for _, flags := range []byte{2, 18} {
		p[33] = flags
		p[27]++
		if !m.send(p) || m.send(p) || len(l.queue) != 1 {
			t.Fatal("retry must leave direct queue exactly once", flags)
		}
		overlayPackets.Put(<-l.queue)
		p[33] = 16
		if !m.send(p) {
			t.Fatal("unrelated traffic diverted")
		}
		overlayPackets.Put(<-l.queue)
	}
}
