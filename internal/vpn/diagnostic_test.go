package vpn

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestDiagnosticPaths(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := "relay"
		if direct {
			name = "direct"
		}
		t.Run(name, func(t *testing.T) {
			servers, configs, _ := meshFixtureWithSetup(t, 3, direct, func(nodes []*Server) {
				nodes[0].cfg.Mesh.Members[2].Relay = true
				nodes[1].cfg.Mesh.Members = append([]MeshMember(nil), nodes[1].cfg.Mesh.Members...)
				nodes[1].cfg.Mesh.Members[0].Endpoints = nil
				nodes[0].mesh.dialTransport = func(ctx context.Context, n MeshMember, e string, c *tls.Config, s *Stats) (*meshConnection, error) {
					if n.ID == nodes[1].cfg.Mesh.ID {
						return nil, errors.New("test direct edge unavailable")
					}
					return dialMeshTransport(ctx, n, e, c, s)
				}
			})
			a, _, _ := startClient(t, configs[0])
			b, _, _ := startClient(t, configs[1])
			stats := configs[0].Stats
			await(t, "both clients", func() bool { return stats.active.Load() == 1 && configs[1].Stats.active.Load() == 1 })
			src, dst := servers[0].Clients()[0].VPNIP, servers[1].Clients()[0].VPNIP
			for _, invalid := range []string{src, "10.77.0.0", "10.77.255.255", "192.0.2.1", "::1", "localhost"} {
				if _, err := stats.Diagnose(t.Context(), invalid); err == nil {
					t.Fatal("accepted", invalid)
				}
			}
			if direct {
				packet := ipPacket(src, dst, 100)
				a.out <- packet
				expected := make([]byte, len(packet))
				meshTransitPacket(expected, packet)
				receivePacket(t, b, expected)
				await(t, "P2P", func() bool {
					return stats.Snapshot().DirectActive == 1 && configs[1].Stats.Snapshot().DirectActive == 1
				})
			}
			ctx := t.Context()
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case p := <-b.in:
						if !diagnosticEcho(p, 8) || diagnosticChecksum(p[:20]) != 0 {
							continue
						}
						if !direct && binary.BigEndian.Uint16(p[26:]) == 1 {
							continue
						}
						source := [4]byte(p[12:16])
						copy(p[12:16], p[16:20])
						copy(p[16:20], source[:])
						p[20], p[22], p[23] = 0, 0, 0
						binary.BigEndian.PutUint16(p[22:], diagnosticChecksum(p[20:]))
						b.out <- p
						b.out <- p
					}
				}
			}()
			result, err := stats.Diagnose(t.Context(), dst)
			if err != nil {
				t.Fatal(err)
			}
			want := diagnosticCount
			if !direct {
				want--
			}
			if len(result.Samples) != diagnosticCount || result.Received != want {
				t.Fatalf("%+v", result)
			}
			for i, s := range result.Samples {
				if s.Path != name || s.Protocol == "" || (s.RTT == nil) != (!direct && i == 1) {
					t.Fatalf("%+v", s)
				}
				if direct && len(s.Hops) > 0 {
					t.Fatal(s.Hops)
				}
				if !direct && s.RTT != nil && !slices.Equal(s.Hops, []netip.Addr{servers[0].cfg.gateway(), servers[2].cfg.gateway(), servers[1].cfg.gateway()}) {
					t.Fatal(s.Hops)
				}
			}
		})
	}
}

func TestDiagnosticSession(t *testing.T) {
	s, c, _ := fixture(t, 2)
	const dst = "10.77.0.3"
	if _, err := c.Stats.Diagnose(t.Context(), dst); !errors.Is(err, ErrDiagnosticOffline) {
		t.Fatal(err)
	}
	startClient(t, c)
	await(t, "client online", func() bool { return len(s.Clients()) == 1 && c.Stats.diagnostic.Load() != nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.Stats.Diagnose(ctx, dst); done <- err }()
	d := c.Stats.diagnostic.Load()
	await(t, "diagnosing", func() bool { return d.pending.Load() != nil })
	if _, err := c.Stats.Diagnose(t.Context(), dst); err == nil {
		t.Fatal("overlapping probes")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || d.pending.Load() != nil {
		t.Fatal("diagnostic not canceled", err)
	}
}
