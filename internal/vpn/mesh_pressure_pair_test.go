package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// Model distinct feedback for the short records at ordinals 6209
// and 6215 of the D→C trace. The intervening frames are not requested.
func TestMeshPressurePair(t *testing.T) {
	for _, mode := range []string{"queued", "deferred", "expired", "failed", "denied", "distant", "oversize", "retired", "noProgress", "cooldown"} {
		t.Run(mode, func(t *testing.T) {
			now := time.UnixMicro(101331915).Add(270 * time.Millisecond)
			const first = 6209
			second := uint64(6215)
			if mode == "distant" {
				second += meshHistorySize / 2
			}
			m := new(meshQUICMetrics)
			m.cwnd.Store(2400)
			m.inflight.Store(2300)
			m.rtt.Store(190000)
			m.acked.Store(8)
			m.lossACKs.Store(5)
			m.timeLossAt.Store(now.Add(-20 * time.Millisecond).UnixNano())
			m.priorTimeLossAt.Store(now.Add(-40 * time.Millisecond).UnixNano())
			h := newMeshHistory(m)
			r := new(meshRepairTestStream)
			h.witness, h.reliable = true, r
			l := &overlayLink{meshQUIC: m, history: h, conn: new(smallCapture)}
			for i, seq := range []uint64{first, second} {
				b := make([]byte, meshSmallHeader)
				b[0] = meshSmallType
				binary.BigEndian.PutUint64(b[2:], seq)
				count := 2
				if mode == "oversize" && i == 1 {
					count = 10
				}
				for range count {
					p := smallPacket("10.77.4.1", "10.77.3.1")
					p[28] = byte(i)
					b = append(b, p...)
				}
				h.remember(seq, b, meshSmallHeader, time.UnixMicro([]int64{101331915, 101410957}[i]))
			}
			h.pending = meshGap{first, first}
			h.expires = now.Add(900 * time.Millisecond)
			h.deferredGap = meshGap{second, second + 1}
			want := 1
			switch mode {
			case "queued":
				h.deferredGap = meshGap{}
				enqueueMeshTestGap(h, second, second+1)
				want = 2
			case "deferred":
				want = 2
			case "expired":
				h.cache[second%meshHistorySize].when = now.Add(-meshDrainTTL)
			case "failed":
				r.short = true
				want = 0
			case "denied":
				l.allow = func(p []byte) bool { return p[28] == 0 }
			case "retired":
				h.marked = second
			case "noProgress":
				m.acked.Store(5)
				want = 0
			case "cooldown":
				h.cache[second%meshHistorySize].lastRetry = now
			}
			h.retry(l, now)
			if got := m.gapRetries.Load(); got != uint64(want) {
				t.Fatal("records", got, "want", want)
			}
			if want == 0 {
				if h.pending.first != first || h.deferredGap.first != second {
					t.Fatal("consumed unsent record")
				}
				return
			}
			var got []uint64
			readMeshRepairs(&r.buf, func(batch [][]byte) {
				for _, p := range batch {
					got = append(got, binary.BigEndian.Uint64(p[2:]))
				}
			})
			if len(got) != want || got[0] != first || (want == 2 && (got[1] != second || h.pending.first != second+1 || h.pending.last != second+1)) {
				t.Fatal(got, h.pending)
			}
		})
	}
}
