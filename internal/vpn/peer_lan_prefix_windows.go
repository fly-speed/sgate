//go:build windows

package vpn

import (
	"golang.org/x/sys/windows"
	"net/netip"
	"unsafe"
)

// GetIpForwardTable2 exposes the real on-link prefix even when GetAdaptersAddresses
// reports /128 for an IPv6 privacy address. Only same-interface, gateway-free,
// live routes participate; a VPN/default/gateway route cannot widen the LAN.
func interfaceLANPrefixes(index int) []netip.Prefix {
	var table *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_UNSPEC, &table) != nil || table == nil {
		return nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > 65536 {
		return nil
	}
	var out []netip.Prefix
	for _, row := range table.Rows() {
		if row.InterfaceIndex != uint32(index) || row.ValidLifetime == 0 {
			continue
		}
		next, ok := windowsLANIP(row.NextHop)
		if !ok || !next.IsUnspecified() {
			continue
		}
		ip, ok := windowsLANIP(row.DestinationPrefix.Prefix)
		bits := int(row.DestinationPrefix.PrefixLength)
		if !ok || bits == 0 || bits >= ip.BitLen() {
			continue
		}
		out = append(out, netip.PrefixFrom(ip, bits).Masked())
	}
	return out
}
func windowsLANIP(raw windows.RawSockaddrInet) (netip.Addr, bool) {
	switch raw.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&raw)).Addr), true
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&raw)).Addr), true
	default:
		return netip.Addr{}, false
	}
}
