package vpn

import "net/netip"

// A host address may be /128 (Windows SLAAC) while its connected network is
// represented by a separate on-link route. Preserve the source address and
// choose the most specific non-host, non-default connected prefix containing it.
func assignedLANPrefix(address netip.Prefix, connected []netip.Prefix) netip.Prefix {
	if !address.IsValid() || address.Bits() != address.Addr().BitLen() {
		return address
	}
	best := 0
	for _, route := range connected {
		if route.IsValid() && route.Bits() > best && route.Bits() < address.Bits() && route.Contains(address.Addr()) {
			best = route.Bits()
		}
	}
	if best > 0 {
		return netip.PrefixFrom(address.Addr(), best)
	}
	return address
}
