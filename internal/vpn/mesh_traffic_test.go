package vpn

import (
	"testing"
)

func TestMeshLinkTrafficAcrossTransports(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			servers, _, devices := meshFixture(t, 2, false, wire)
			peer := func(s *Server) *MeshTrafficSnapshot {
				t.Helper()
				for _, n := range s.MeshNodes() {
					if !n.Self {
						if n.Hops != 1 || n.Traffic == nil {
							t.Fatalf("missing link counters: %+v", n)
						}
						return n.Traffic
					}
				}
				t.Fatal("missing neighbor")
				return nil
			}
			a, b := peer(servers[0]), peer(servers[1])
			if a.Generation == 0 || b.Generation == 0 {
				t.Fatal("missing link generation")
			}
			packet := ipPacket(servers[0].cfg.gateway().String(), servers[1].cfg.gateway().String(), 1200)
			devices[0].out <- packet
			receivePacket(t, devices[1], packet)
			reply := ipPacket(servers[1].cfg.gateway().String(), servers[0].cfg.gateway().String(), 100)
			devices[1].out <- reply
			receivePacket(t, devices[0], reply)
			await(t, "link payload counters", func() bool {
				return peer(servers[0]).TX >= a.TX+uint64(len(packet)) && peer(servers[1]).TX >= b.TX+uint64(len(reply))
			})
			nextA, nextB := peer(servers[0]), peer(servers[1])
			if nextA.TX-a.TX != uint64(len(packet)) || nextA.RX-a.RX != uint64(len(reply)) || nextB.TX-b.TX != uint64(len(reply)) || nextB.RX-b.RX != uint64(len(packet)) {
				t.Fatalf("wrong payload totals: before=%+v/%+v after=%+v/%+v", a, b, nextA, nextB)
			}
			if nextA.Generation != a.Generation {
				t.Fatal("generation changed on polling")
			}
			// Distinct connections must never share a generation, even in one VPN session.
			servers[0].mesh.mu.Lock()
			link := servers[0].mesh.links[servers[1].cfg.Mesh.ID]
			servers[0].mesh.mu.Unlock()
			replacement := newOverlayTransportLink(link.conn, link.stream, servers[0].cfg.Stats)
			if replacement.trafficGeneration == a.Generation || replacement.trafficTX.Load() != 0 {
				t.Fatal("new link did not reset counters/generation")
			}
		})
	}
}
