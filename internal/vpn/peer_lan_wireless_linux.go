//go:build linux

package vpn

import (
	"net"
	"os"
	"path/filepath"
)

// Resolve the actual bound source interface once per socket, never per packet.
func nativeLANWireless(local net.Addr) bool {
	u, ok := local.(*net.UDPAddr)
	if !ok {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || !ip.Equal(u.IP) {
				continue
			}
			if info, err := os.Stat(filepath.Join("/sys/class/net", iface.Name, "wireless")); err == nil && info.IsDir() {
				return true
			}
			return false
		}
	}
	return false
}
