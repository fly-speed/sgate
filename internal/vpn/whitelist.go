package vpn

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"strings"
)

// ParseIPWhitelist accepts IPv4 hosts, CIDRs and inclusive start-end ranges.
func ParseIPWhitelist(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if first, last, ok := strings.Cut(entry, "-"); ok {
			a, e1 := netip.ParseAddr(strings.TrimSpace(first))
			b, e2 := netip.ParseAddr(strings.TrimSpace(last))
			if e1 != nil || e2 != nil || !a.Is4() || !b.Is4() || a.Compare(b) > 0 {
				return nil, fmt.Errorf("invalid IPv4 whitelist range %q", entry)
			}
			aa, bb := a.As4(), b.As4()
			start, end := uint64(binary.BigEndian.Uint32(aa[:])), uint64(binary.BigEndian.Uint32(bb[:]))
			for start <= end {
				size := min(bits.TrailingZeros32(uint32(start)), bits.Len64(end-start+1)-1)
				var address [4]byte
				binary.BigEndian.PutUint32(address[:], uint32(start))
				out = append(out, netip.PrefixFrom(netip.AddrFrom4(address), 32-size))
				start += uint64(1) << size
			}
		} else if p, err := netip.ParsePrefix(entry); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked())
		} else if ip, err := netip.ParseAddr(entry); err == nil && ip.Is4() {
			out = append(out, netip.PrefixFrom(ip, 32))
		} else {
			return nil, fmt.Errorf("invalid IPv4 whitelist entry %q (use IP, CIDR or start-end)", entry)
		}
	}
	return out, nil
}

func whitelisted(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func validateIPWhitelist(prefixes []netip.Prefix, network netip.Prefix) error {
	for _, prefix := range prefixes {
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			return fmt.Errorf("IP whitelist requires IPv4 prefixes")
		}
		if prefix.Overlaps(network) {
			return fmt.Errorf("IP whitelist %s overlaps VPN subnet %s", prefix, network)
		}
	}
	return nil
}

// Subtract instead of installing competing physical routes: even a more
// specific VPN route must never override an entry in the whitelist.
func excludeWhitelist(routes, whitelist []netip.Prefix) []netip.Prefix {
	if len(whitelist) == 0 {
		return routes
	}
	var result []netip.Prefix
	seen := map[netip.Prefix]bool{}
	var visit func(netip.Prefix)
	visit = func(route netip.Prefix) {
		split := false
		for _, prefix := range whitelist {
			if !route.Overlaps(prefix) {
				continue
			}
			if prefix.Bits() <= route.Bits() {
				return
			}
			split = true
		}
		if !split {
			if !seen[route] {
				result = append(result, route)
				seen[route] = true
			}
			return
		}
		size := route.Bits() + 1
		left := netip.PrefixFrom(route.Addr(), size)
		address := route.Addr().As4()
		value := binary.BigEndian.Uint32(address[:]) | uint32(1)<<(32-size)
		binary.BigEndian.PutUint32(address[:], value)
		visit(left)
		visit(netip.PrefixFrom(netip.AddrFrom4(address), size))
	}
	for _, route := range routes {
		visit(route.Masked())
	}
	return result
}

func (o NetworkOptions) withIPWhitelist() (NetworkOptions, error) {
	if o.Server {
		return o, nil
	}
	if err := validateIPWhitelist(o.IPWhitelist, o.Network); err != nil {
		return o, err
	}
	exclusions := o.IPWhitelist
	if len(exclusions) > 0 && o.Endpoint.Is4() {
		// Splitting a route can produce an endpoint /32. Never compete with
		// the physical endpoint pin installed by the platform network setup.
		exclusions = append(append([]netip.Prefix(nil), exclusions...), netip.PrefixFrom(o.Endpoint, 32))
	}
	o.Routes = excludeWhitelist(o.Routes, exclusions)
	// Per-interface DNS resolvers may bind sockets to the TUN. Do not assign
	// a direct-only server to that interface; keep system DNS if none remain.
	if len(o.IPWhitelist) > 0 {
		dns := make([]netip.Addr, 0, len(o.DNS))
		for _, ip := range o.DNS {
			if !whitelisted(o.IPWhitelist, ip) {
				dns = append(dns, ip)
			}
		}
		o.DNS = dns
	}
	return o, nil
}
