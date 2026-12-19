//go:build !meshdiag

package vpn

import (
	ip4 "golang.org/x/net/ipv4"
	"syscall"
)

func enableMeshTimestamps(syscall.RawConn)              {}
func meshReadWouldBlock()                               {}
func (*meshSocketReader) observeMeshRead([]ip4.Message) {}

func measureMeshReceive(uintptr, bool) {}
