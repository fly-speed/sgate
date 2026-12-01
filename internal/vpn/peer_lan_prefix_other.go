//go:build !windows

package vpn

import "net/netip"

func interfaceLANPrefixes(int) []netip.Prefix { return nil }
