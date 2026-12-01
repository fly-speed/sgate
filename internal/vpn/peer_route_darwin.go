//go:build darwin

package vpn

import (
	"errors"
	"net"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func defaultPhysicalRoute() (physicalRoute, error) {
	raw, e := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if e != nil {
		return physicalRoute{}, e
	}
	messages, e := route.ParseRIB(route.RIBTypeRoute, raw)
	if e != nil {
		return physicalRoute{}, e
	}
	var best physicalRoute
	found := false
	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_UP == 0 || len(m.Addrs) <= unix.RTAX_GATEWAY {
			continue
		}
		dst, ok := m.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok || dst.IP != [4]byte{} {
			continue
		}
		if len(m.Addrs) > unix.RTAX_NETMASK {
			if mask, ok := m.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok && mask.IP != [4]byte{} {
				continue
			}
		}
		i, e := net.InterfaceByIndex(m.Index)
		if e != nil || interfaceUnsafe(i.Name) || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagRunning == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		metric := uint32(0)
		if m.Flags&unix.RTF_IFSCOPE != 0 {
			metric = 1
		}
		gateway := ""
		if g, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok {
			gateway = net.IP(g.IP[:]).String()
		}
		if !found || metric < best.Metric {
			best = physicalRoute{i.Name, gateway, metric}
			found = true
		}
	}
	if !found {
		return best, errors.New("no physical IPv4 default route")
	}
	return best, nil
}
