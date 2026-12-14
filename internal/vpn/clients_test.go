package vpn

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReconnectBackoffResetsAfterEstablishedSession(t *testing.T) {
	s, c, remote := fixtureWire(t, 4, NoiseConfig{}, "udp")
	c.RetryMin, c.RetryMax = 100*time.Millisecond, 2*time.Second
	local, _, _ := startClient(t, c)
	await(t, "initial connection", func() bool { return c.Stats.Snapshot().Active == 1 })
	for i := uint64(1); i <= 5; i++ {
		s.mu.Lock()
		p := s.peers[c.ClientIP]
		s.mu.Unlock()
		if p == nil {
			t.Fatal("missing authenticated peer")
		}
		start := time.Now()
		p.conn.CloseWithError(0, "test independent outage")
		await(t, "reconnected", func() bool { return c.Stats.Snapshot().Connections > i && c.Stats.Snapshot().Active == 1 })
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("established sessions accumulated reconnect backoff: %s", elapsed)
		}
		packet := ipPacket(c.ClientIP.String(), "8.8.8.8", 80)
		local.out <- packet
		receivePacket(t, remote, packet)
	}
}

func TestServerClientsReflectAuthenticatedAddressesAndDisconnect(t *testing.T) {
	for _, wire := range []string{"quic", "tcp", "wss", "udp"} {
		t.Run(wire, func(t *testing.T) {
			s, c, _ := fixtureWire(t, 4, NoiseConfig{}, wire)
			if len(s.Clients()) != 0 {
				t.Fatal("unexpected client")
			}
			result := Probe(context.Background(), c)
			if !result.OK {
				t.Fatal(result)
			}
			if len(s.Clients()) != 0 {
				t.Fatal("probe appeared as an online client")
			}
			c.ClientIP = netip.Addr{}
			_, cancel, _ := startClient(t, c)
			await(t, "authenticated client", func() bool { return c.Stats.Snapshot().Active == 1 })
			clients := s.Clients()
			if len(clients) != 1 {
				t.Fatal(clients)
			}
			client := clients[0]
			host, _, err := net.SplitHostPort(client.RemoteAddress)
			if err != nil || client.PublicIP != host || host != "127.0.0.1" || client.VPNIP != "10.77.0.2" || client.Transport != wire {
				t.Fatal(client, err)
			}
			cancel()
			await(t, "disconnected client disappears", func() bool { return len(s.Clients()) == 0 })
		})
	}
}

func TestServerClientTrafficIsolatedAcrossTransports(t *testing.T) {
	for _, wire := range []string{"quic", "tcp", "wss", "udp"} {
		t.Run(wire, func(t *testing.T) {
			noise := NoiseConfig{Rate: 2048, Traffic: true, Idle: true}
			s, c, remote := fixtureWire(t, 4, noise, wire)
			c.Noise = noise
			local, _, _ := startClient(t, c)
			second := c
			second.ClientIP = netip.MustParseAddr("10.77.0.3")
			second.Stats = &Stats{}
			other, _, _ := startClient(t, second)
			// The server registers peers before writing their welcome responses.
			// Wait for client-side activation too; otherwise the TUN reader may
			// consume and discard the test packet while its handshake finishes.
			await(t, "both clients ready", func() bool {
				return len(s.Clients()) == 2 && c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1
			})
			for i, dev := range []*memoryDevice{local, other} {
				ip := []string{"10.77.0.2", "10.77.0.3"}[i]
				out := ipPacket(ip, "8.8.8.8", 60+i*40)
				dev.out <- out
				receivePacket(t, remote, out)
				in := ipPacket("8.8.8.8", ip, 80+i*40)
				remote.out <- in
				receivePacket(t, dev, in)
			}
			await(t, "separate business and padding counters", func() bool {
				clients := s.Clients()
				if len(clients) != 2 {
					return false
				}
				for i, client := range clients {
					if client.Generation == "" || client.Stats.TX != uint64(80+i*40) || client.Stats.RX != uint64(60+i*40) || client.Stats.NoiseTX == 0 || client.Stats.NoiseRX == 0 {
						return false
					}
				}
				return true
			})
			old := s.Clients()[0]
			s.mu.Lock()
			p := s.peers[c.ClientIP]
			s.mu.Unlock()
			p.conn.CloseWithError(0, "test reconnect counters")
			await(t, "new connection resets only its own counters", func() bool {
				clients := s.Clients()
				return len(clients) == 2 && clients[0].Generation != old.Generation && clients[0].Stats.TX == 0 && clients[0].Stats.RX == 0 && clients[1].Stats.TX == 120 && clients[1].Stats.RX == 100
			})
		})
	}
}

func TestDisconnectOnlineClientOnlyCurrentSession(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			s, c, _ := fixtureWire(t, 4, NoiseConfig{}, wire)
			second := c
			second.ClientIP = c.ClientIP.Next()
			second.Stats = &Stats{}
			startClient(t, c)
			startClient(t, second)
			await(t, "online pair", func() bool {
				return len(s.OnlineClients()) == 2 && c.Stats.Snapshot().Active == 1 && second.Stats.Snapshot().Active == 1
			})
			lookup := func(ip netip.Addr) string {
				for _, row := range s.OnlineClients() {
					if row.VPNIP == ip {
						if row.Username != "" || row.Transport != wire || row.Remote == "" {
							t.Fatal(row)
						}
						if _, err := time.Parse(time.RFC3339Nano, row.ConnectedAt); err != nil {
							t.Fatal(err)
						}
						return row.ID
					}
				}
				return ""
			}
			id, other := lookup(c.ClientIP), lookup(second.ClientIP)
			if id == "" || other == "" || s.DisconnectClient("") || !s.DisconnectClient(id) {
				t.Fatal("disconnect failed")
			}
			await(t, "client rejoined", func() bool { return c.Stats.Snapshot().Connections >= 2 && len(s.OnlineClients()) == 2 })
			if s.DisconnectClient(id) || lookup(c.ClientIP) == id || lookup(second.ClientIP) != other || second.Stats.Snapshot().Connections != 1 {
				t.Fatal("session isolation")
			}
		})
	}
}
