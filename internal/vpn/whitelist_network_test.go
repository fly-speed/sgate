//go:build darwin || linux

package vpn

import (
	"net/netip"
	"strings"
	"testing"
)

func TestWhitelistNetworkDoesNotInstallTunnelDNSOrMatchingRoutes(t *testing.T) {
	o := NetworkOptions{Interface: "sgate-test", Network: netip.MustParsePrefix("10.77.0.0/24"), ClientIP: netip.MustParseAddr("10.77.0.2"), MTU: 1280, Endpoint: netip.MustParseAddr("192.0.2.1"), Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}, DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, DNSService: "Wi-Fi", IPWhitelist: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("10.77.1.1/32"), netip.MustParsePrefix("192.0.2.0/32")}}
	var added, removed int
	run := func(name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		switch {
		case line == "ip -4 route get 192.0.2.1":
			return "192.0.2.1 via 192.168.1.1 dev eth0", nil
		case line == "route -n get 192.0.2.1":
			return "destination: default\ngateway: 192.168.1.1\ninterface: en0", nil
		case name == "networksetup" || name == "resolvectl":
			t.Fatal("changed DNS despite all servers being whitelisted", line)
		}
		if strings.Contains(line, "route") && strings.Contains(line, o.Interface) {
			for _, arg := range args {
				if prefix, err := netip.ParsePrefix(arg); err == nil {
					if name == "ip" && prefix == o.Network {
						t.Fatal("competed with connected subnet route", line)
					}
					if prefix.Contains(o.Endpoint) {
						t.Fatal("competed with endpoint pin", line)
					}
					for _, excluded := range o.IPWhitelist {
						if prefix.Overlaps(excluded) {
							t.Fatal("installed excluded route", line)
						}
					}
					if strings.Contains(line, " add ") {
						added++
					} else if strings.Contains(line, " del ") || strings.Contains(line, " delete ") {
						removed++
					}
				}
			}
		}
		return "", nil
	}
	undo, err := applyNetwork(o, run)
	if err != nil {
		t.Fatal(err)
	}
	undo()
	if added == 0 || removed != added {
		t.Fatal("split routes not cleaned up", added, removed)
	}
}
