//go:build !linux

package vpn

import "net"

func nativeLANWireless(net.Addr) bool { return false }
