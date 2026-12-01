//go:build windows

package vpn

import (
	"encoding/binary"
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// MIB_IPFORWARDTABLE consists of a DWORD count followed by fixed 56-byte
// MIB_IPFORWARDROW entries. This API avoids spawning PowerShell on every poll.
func defaultPhysicalRoute() (physicalRoute, error) {
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpForwardTable")
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
		return physicalRoute{}, errors.New("cannot size IPv4 route table")
	}
	if size < 4 || size > 16*1024*1024 {
		return physicalRoute{}, errors.New("invalid IPv4 route table size")
	}
	buf := make([]byte, size)
	r, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return physicalRoute{}, windows.Errno(r)
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	var best physicalRoute
	found := false
	for j := 0; j < count && 4+(j+1)*56 <= len(buf); j++ {
		row := buf[4+j*56 : 4+(j+1)*56]
		if binary.LittleEndian.Uint32(row[:4]) != 0 || binary.LittleEndian.Uint32(row[4:8]) != 0 {
			continue
		}
		index := int(binary.LittleEndian.Uint32(row[16:20]))
		i, e := net.InterfaceByIndex(index)
		if e != nil || interfaceUnsafe(i.Name) || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagRunning == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		metric := binary.LittleEndian.Uint32(row[36:40])
		if !found || metric < best.Metric {
			best = physicalRoute{i.Name, net.IP(row[12:16]).String(), metric}
			found = true
		}
	}
	if !found {
		return best, errors.New("no physical IPv4 default route")
	}
	return best, nil
}
