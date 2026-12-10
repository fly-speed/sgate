package vpn

import (
	"net/netip"
	"testing"
	"time"
)

func TestDynamicMeshPeerRequestForServerHostDoesNotBreakLink(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			servers, _, devices := meshFixtureWithSetup(t, 2, false, dynamicMeshSetup(t, false), wire)
			a, b := servers[0], servers[1]
			await(t, "remote host ownership", func() bool { n, ok := a.cfg.Mesh.owner(b.cfg.gateway()); return ok && n.ID == b.cfg.Mesh.ID })
			generation := func(s *Server) uint64 {
				for _, n := range s.MeshNodes() {
					if !n.Self && n.Traffic != nil {
						return n.Traffic.Generation
					}
				}
				return 0
			}
			before := generation(a)
			// Simulate a legacy P2P-capable client asking to connect to a server IP.
			for range 3 {
				m := peerMessage{Kind: "request", To: b.cfg.gateway(), Peer: peerDescriptor{IP: a.cfg.Mesh.LocalIP.Next()}}
				if !a.mesh.message(b.cfg.Mesh.ID, m) {
					t.Fatal("request not queued")
				}
				packet := ipPacket(a.cfg.gateway().String(), b.cfg.gateway().String(), 100)
				devices[0].out <- packet
				receivePacket(t, devices[1], packet)
			}
			time.Sleep(50 * time.Millisecond)
			if generation(a) != before || generation(b) == 0 {
				t.Fatal("benign host request disconnected mesh")
			}
			remote, _ := b.cfg.Mesh.member(a.cfg.Mesh.ID)
			bad := peerMessage{Kind: "request", To: b.cfg.gateway(), Peer: peerDescriptor{IP: netip.MustParseAddr("192.0.2.1")}}
			if err := b.meshPeerMessage(remote, bad); err == nil {
				t.Fatal("spoofed source bypassed ownership check")
			}
		})
	}
}
