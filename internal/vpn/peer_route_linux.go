//go:build linux

package vpn

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
)

func defaultPhysicalRoute() (physicalRoute, error) {
	raw, e := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if e != nil {
		return physicalRoute{}, e
	}
	messages, e := syscall.ParseNetlinkMessage(raw)
	if e != nil {
		return physicalRoute{}, e
	}
	var best physicalRoute
	found := false
	for _, m := range messages {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < 12 || m.Data[0] != syscall.AF_INET || m.Data[1] != 0 || m.Data[4] != syscall.RT_TABLE_MAIN {
			continue
		}
		attrs, e := syscall.ParseNetlinkRouteAttr(&m)
		if e != nil {
			continue
		}
		var index int
		var metric uint32
		var gateway string
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.RTA_OIF:
				if len(a.Value) >= 4 {
					index = int(binary.NativeEndian.Uint32(a.Value))
				}
			case syscall.RTA_PRIORITY:
				if len(a.Value) >= 4 {
					metric = binary.NativeEndian.Uint32(a.Value)
				}
			case syscall.RTA_GATEWAY:
				if len(a.Value) >= 4 {
					gateway = net.IP(a.Value[:4]).String()
				}
			}
		}
		i, e := net.InterfaceByIndex(index)
		if e != nil || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagRunning == 0 || interfaceUnsafe(i.Name) || i.Flags&net.FlagLoopback != 0 {
			continue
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
