//go:build meshdiag

package vpn

import (
	"encoding/binary"
	"runtime/metrics"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	ip4 "golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

var meshArrivalBounds = [8]uint64{50, 100, 250, 500, 1000, 2500, 10000, 50000}
var meshArrival [2][10]atomic.Uint64
var meshWouldBlock, meshReceiveCalls atomic.Uint64
var meshReceiveBatch [8]atomic.Uint64

var meshSingleCalls, meshSinglePackets atomic.Uint64

func measureMeshReceive(n uintptr, single bool) {
	if single {
		meshSingleCalls.Add(1)
		if n == 1 {
			meshSinglePackets.Add(1)
		}
		return
	}
	meshReceiveCalls.Add(1)
	if n > 0 && n <= uintptr(len(meshReceiveBatch)) {
		meshReceiveBatch[n-1].Add(1)
	}
}

func enableMeshTimestamps(raw syscall.RawConn) {
	// Best effort. Unavailable timestamps have a separate bin.
	_ = raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1) })
}

func meshReadWouldBlock() { meshWouldBlock.Add(1) }

func (r *meshSocketReader) observeMeshRead(ms []ip4.Message) {
	if r.n == 0 {
		return
	}
	now := time.Now().UnixNano()
	k := 0
	if r.peer != nil {
		k = 1
	}
	for i := 0; i < r.n; i++ {
		b := ms[i].OOB[:min(uint64(len(ms[i].OOB)), r.hdr[i].msg.Controllen)]
		meshArrival[k][meshArrivalBin(b, now)].Add(1)
	}
}

// Linux software RX timestamps and UnixNano share CLOCK_REALTIME.
// A clock step can invalidate the difference. Never use it for routing.
func meshArrivalBin(b []byte, now int64) int {
	for len(b) > 0 {
		hdr, body, rest, e := unix.ParseOneSocketControlMessage(b)
		if e != nil {
			break
		}
		if hdr.Level == unix.SOL_SOCKET && hdr.Type == unix.SCM_TIMESTAMPNS && len(body) == 16 {
			sec, nsec := binary.LittleEndian.Uint64(body), binary.LittleEndian.Uint64(body[8:])
			if now < 0 || sec > uint64(now)/1e9 || nsec >= 1e9 {
				return 9
			}
			t := sec*1e9 + nsec
			if t > uint64(now) {
				return 9
			}
			for i, us := range meshArrivalBounds {
				if uint64(now)-t <= us*1000 {
					return i
				}
			}
			return 8
		}
		b = rest
	}
	return 9
}

func meshReceiveSnapshot() *MeshReceiveProfile {
	s := &MeshReceiveProfile{UpperUS: meshArrivalBounds, ReadWouldBlock: meshWouldBlock.Load()}
	s.SingleCalls = meshSingleCalls.Load()
	s.SinglePackets = meshSinglePackets.Load()
	s.ReceiveCalls = meshReceiveCalls.Load()
	s.SendCalls, s.SendErrors = quic.MeshSendCounts()
	for i := range s.ReceiveBatch {
		s.ReceiveBatch[i] = meshReceiveBatch[i].Load()
	}
	for i := range s.Listener {
		s.Listener[i] = meshArrival[0][i].Load()
		s.Dialer[i] = meshArrival[1][i].Load()
	}
	samples := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64Histogram {
		for _, n := range samples[0].Value.Float64Histogram().Counts {
			s.SchedulerSamples += n
		}
	}
	return s
}
