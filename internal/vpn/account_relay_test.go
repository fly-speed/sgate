package vpn

import (
	"net/netip"
	"testing"

	"sgate/internal/tunnel"
)

func TestVPNAccountRelayPolicy(t *testing.T) {
	for _, mode := range []string{"local", "mesh", "direct"} {
		t.Run(mode, func(t *testing.T) {
			var s, other *Server
			var a, b Config
			var host *memoryDevice
			if mode == "local" {
				s, a, host = fixtureWire(t, 4, NoiseConfig{}, "quic", func(c *Config) { c.AllowClientToClient = true })
				b = a
				b.ClientIP = netip.MustParseAddr("10.77.0.3")
				b.Stats = &Stats{}
				b.Username, b.Password = "bob", "bob-password"
				other = s
			} else {
				servers, configs, devices := meshFixture(t, 2, mode == "direct")
				s, other = servers[0], servers[1]
				a, b, host = configs[0], configs[1], devices[1]
			}
			a.Username, a.Password = "alice", "alice-password"
			apply := func(block, disable bool) {
				var cfg Config
				if err := cfg.setAccounts("", []tunnel.Account{
					{Username: "alice", Password: a.Password, NoRelay: block, Disabled: disable},
					{Username: "bob", Password: "bob-password"},
				}, true); err != nil {
					t.Fatal(err)
				}
				s.UpdateAccounts(cfg)
			}
			apply(true, false)
			left, _, _ := startClient(t, a)
			right, _, _ := startClient(t, b)
			await(t, "online", func() bool { return a.Stats.Snapshot().Active == 1 && b.Stats.Snapshot().Active == 1 })
			src := s.Clients()[0].VPNIP
			peers := other.Clients()
			dst := peers[len(peers)-1].VPNIP
			out, back := ipPacket(src, dst, 100), ipPacket(dst, src, 120)
			if mode == "direct" {
				left.out <- out
				right.out <- back
				await(t, "direct despite relay restriction", func() bool { return a.Stats.Snapshot().DirectActive == 1 && b.Stats.Snapshot().DirectActive == 1 })
				left.out <- out
				receivePacket(t, right, out)
				right.out <- back
				receivePacket(t, left, back)
				return
			}
			checkBlocked := func() {
				before := s.cfg.Stats.Snapshot().Drops
				left.out <- out
				await(t, "blocked outbound relay", func() bool { return s.cfg.Stats.Snapshot().Drops > before })
				before = s.cfg.Stats.Snapshot().Drops
				right.out <- back
				await(t, "blocked inbound relay", func() bool { return s.cfg.Stats.Snapshot().Drops > before })
			}
			checkBlocked()
			packet := ipPacket(src, other.cfg.gateway().String(), 110)
			left.out <- packet
			receivePacket(t, host, packet)
			if mode == "local" {
				internet := ipPacket(src, "8.8.8.8", 110)
				left.out <- internet
				receivePacket(t, host, internet)
			}
			apply(false, false)
			left.out <- out
			receivePacket(t, right, out)
			right.out <- back
			receivePacket(t, left, back)
			apply(true, false)
			checkBlocked()
			if a.Stats.Snapshot().Connections != 1 || b.Stats.Snapshot().Connections != 1 {
				t.Fatal("policy change interrupted sessions")
			}
			apply(true, true)
			await(t, "disabled account disconnected", func() bool { return a.Stats.Snapshot().Active == 0 })
			if b.Stats.Snapshot().Active != 1 {
				t.Fatal("unrelated client disconnected")
			}
		})
	}
}
