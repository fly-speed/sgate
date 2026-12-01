package vpn

import (
	"net/netip"
	"testing"
)

func TestAssignedLANPrefixRetainsSourceAndRejectsDefaults(t *testing.T) {
	source := netip.MustParsePrefix("2001:db8:1234:1::abcd/128")
	routes := []netip.Prefix{netip.MustParsePrefix("::/0"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001:db8:1234:1::/64"), source}
	got := assignedLANPrefix(source, routes)
	if got.Addr() != source.Addr() || got.Bits() != 64 || !got.Contains(netip.MustParseAddr("2001:db8:1234:1::beef")) {
		t.Fatal("SLAAC connected prefix missing", got)
	}
	if assignedLANPrefix(source, routes[:1]) != source {
		t.Fatal("default route widened the physical LAN")
	}
	explicit := netip.MustParsePrefix("2001:db8:1234:1::abcd/96")
	if assignedLANPrefix(explicit, routes) != explicit {
		t.Fatal("explicit interface subnet overridden")
	}
	v4 := netip.MustParsePrefix("192.0.2.7/32")
	if got := assignedLANPrefix(v4, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); got.Addr() != v4.Addr() || got.Bits() != 24 {
		t.Fatal("IPv4 host route", got)
	}
}
