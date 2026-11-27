package vpn

import (
	"net/netip"
	"testing"
)

func TestParseIPWhitelist(t *testing.T) {
	for _, raw := range []string{"::1", "::/0", "192.0.2.1,", "192.0.2.10-192.0.2.1", "192.0.2.1-::1", "host.test", "192.0.2.999", "192.0.2.1-", ","} {
		if _, err := ParseIPWhitelist(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"", "  "} {
		got, err := ParseIPWhitelist(raw)
		if err != nil || len(got) != 0 {
			t.Fatal(got, err)
		}
	}
	got, err := ParseIPWhitelist(" 192.0.2.1 , 198.51.100.123/24, 203.0.113.10 - 203.0.113.20 ")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"192.0.2.1": true, "192.0.2.2": false, "198.51.100.0": true, "198.51.100.255": true, "198.51.101.0": false, "203.0.113.9": false, "203.0.113.10": true, "203.0.113.20": true, "203.0.113.21": false} {
		if whitelisted(got, netip.MustParseAddr(ip)) != want {
			t.Fatal(ip, got)
		}
	}
	for _, raw := range []string{"0.0.0.0-255.255.255.255", "0.0.0.0-0.0.0.0", "255.255.255.255-255.255.255.255"} {
		got, err := ParseIPWhitelist(raw)
		if err != nil || len(got) != 1 {
			t.Fatal(raw, got, err)
		}
	}
}

func TestWhitelistExcludesEveryMatchingRoute(t *testing.T) {
	whitelist, err := ParseIPWhitelist("192.0.2.10-192.0.2.20,192.0.2.16/30,192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.12/32")}
	got := excludeWhitelist(routes, whitelist)
	seen := map[netip.Prefix]bool{}
	for _, route := range got {
		if seen[route] {
			t.Fatal("duplicate", route)
		}
		seen[route] = true
		for _, excluded := range whitelist {
			if route.Overlaps(excluded) {
				t.Fatal("whitelisted address routed to VPN", route, excluded)
			}
		}
	}
	// Exhaustively check both boundaries and the rest of the surrounding subnet.
	for i := 0; i < 256; i++ {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		if whitelisted(got, ip) != (i < 10 || i > 20) {
			t.Fatal("incorrect coverage", ip)
		}
	}
	for _, ip := range []string{"0.0.0.0", "127.255.255.255", "128.0.0.0", "255.255.255.255"} {
		if !whitelisted(got, netip.MustParseAddr(ip)) {
			t.Fatal("lost unrelated route", ip)
		}
	}
	if len(routes) != 4 || routes[1].Bits() != 1 {
		t.Fatal("input mutated")
	}
	if len(excludeWhitelist(routes, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})) != 0 {
		t.Fatal("full exclusion failed")
	}
}

func TestIntegratedIPWhitelistValidationAndRestart(t *testing.T) {
	fs := integratedSettings(t)
	fs.Set("vpn-mode", "only")
	before, err := Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	fs.Set("vpn-ip-whitelist", "192.0.2.1,1.1.1.1,198.51.100.10-198.51.100.20")
	after, err := Prepare("client", fs)
	if err != nil {
		t.Fatal(err)
	}
	if before.Fingerprint == after.Fingerprint || len(after.Config.IPWhitelist) == 0 {
		t.Fatal("whitelist not applied or restart not requested")
	}
	n, err := after.Network.withIPWhitelist()
	if err != nil {
		t.Fatal(err)
	}
	if whitelisted(n.Routes, netip.MustParseAddr("1.1.1.1")) || !whitelisted(n.Routes, netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("incorrect routing")
	}
	fs.Set("vpn-manage-network", "false")
	if _, err := Prepare("client", fs); err == nil {
		t.Fatal("unmanaged whitelist accepted")
	}
	fs.Set("vpn-manage-network", "true")
	for _, raw := range []string{"10.77.0.2", "10.0.0.0/8", "10.76.255.255-10.77.0.1", "::1"} {
		fs.Set("vpn-ip-whitelist", raw)
		if _, err := Prepare("client", fs); err == nil {
			t.Fatal("invalid whitelist accepted", raw)
		}
	}
}

func TestClientNeverSendsWhitelistedPackets(t *testing.T) {
	for _, transport := range []string{"quic", "tcp", "wss", "udp"} {
		t.Run(transport, func(t *testing.T) {
			_, config, serverDevice := fixtureWire(t, 1, NoiseConfig{}, transport)
			config.IPWhitelist = []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
			device, _, _ := startClient(t, config)
			await(t, "connected", func() bool { return config.Stats.Snapshot().Active == 1 })
			blocked := ipPacket("10.77.0.2", "8.8.8.8", 100)
			allowed := ipPacket("10.77.0.2", "1.1.1.1", 100)
			device.out <- blocked
			device.out <- allowed
			receivePacket(t, serverDevice, allowed)
			if config.Stats.Snapshot().Drops != 1 {
				t.Fatal("whitelist packet was not dropped")
			}
		})
	}
}

func TestWhitelistPreservesEndpointPinAndFiltersTunnelDNS(t *testing.T) {
	whitelist, err := ParseIPWhitelist("192.0.2.0,1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	o := NetworkOptions{Network: netip.MustParsePrefix("10.77.0.0/24"), Endpoint: netip.MustParseAddr("192.0.2.1"), Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}, IPWhitelist: whitelist, DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}}
	got, err := o.withIPWhitelist()
	if err != nil {
		t.Fatal(err)
	}
	if whitelisted(got.Routes, o.Endpoint) || whitelisted(got.Routes, netip.MustParseAddr("192.0.2.0")) || !whitelisted(got.Routes, netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("endpoint pin conflicts with split routes")
	}
	if len(got.DNS) != 1 || got.DNS[0].String() != "8.8.8.8" || len(o.DNS) != 2 || len(o.IPWhitelist) != 2 {
		t.Fatal("DNS filter failed or input mutated", got)
	}
}
