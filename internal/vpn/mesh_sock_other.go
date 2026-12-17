//go:build !linux || !amd64

package vpn

import "net"

func meshFastSocket(c net.PacketConn) net.PacketConn { return c }
