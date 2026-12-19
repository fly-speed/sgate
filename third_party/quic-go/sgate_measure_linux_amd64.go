//go:build meshdiag

package quic

import "sync/atomic"

var meshSendCalls, meshSendErrors atomic.Uint64

func measureMeshSend(failed bool) {
	meshSendCalls.Add(1)
	if failed {
		meshSendErrors.Add(1)
	}
}

// MeshSendCounts counts attempts on the single-packet Linux IPv4 raw
// sendmsg/sendto path. Other sockets and queued fallback writes are excluded.
func MeshSendCounts() (calls, failed uint64) {
	return meshSendCalls.Load(), meshSendErrors.Load()
}
