//go:build !linux

package vpn

import "net"

func newTLSReceiveListener(l net.Listener) net.Listener { return l }

func setTLSReceiveMode(net.Conn, bool) {}
