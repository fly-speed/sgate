package vpn

import (
	"encoding/binary"
	"encoding/csv"
	"os"
	"strconv"
	"testing"
	"time"
)

// Replay encrypted datagram timing and sizes as synthetic requests on
// an otherwise quiet link. A partial credit pulse lasts less than the
// fallback timer. No assumption about which real packets carried ACKs.
func TestMeshDetourPartialCredit(t *testing.T) {
	f, err := os.Open("testdata/mesh_b_detour_loss.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 55 {
		t.Fatal(err, len(rows))
	}
	for _, mode := range []string{"full-threshold", "partial", "stale", "revoke", "pto", "queue"} {
		t.Run(mode, func(t *testing.T) {
			var prior int64
			count, wakes, sent := 0, 0, 0
			for _, row := range rows[1:] {
				us, err := strconv.ParseInt(row[0], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				n, err := strconv.Atoi(row[2])
				if err != nil {
					t.Fatal(err)
				}
				at := time.UnixMicro(us)
				prev := prior
				prior = at.UnixNano()
				if n < 132 || n > 1024 || prev == 0 || prior-prev > int64(40*time.Millisecond) {
					continue
				}
				count++
				m := new(meshQUICMetrics)
				m.cwnd.Store(2400)
				m.inflight.Store(2390)
				m.lastLoss.Store(prior)
				m.previousLoss.Store(prev)
				h := newMeshHistory(m)
				stream := new(meshRepairTestStream)
				h.witness, h.reliable = true, stream
				c := new(smallCapture)
				l := &overlayLink{meshQUIC: m, history: h, conn: c, queue: make(chan *overlayPacket, 1)}
				data := make([]byte, meshSmallHeader)
				data[0] = meshSmallType
				binary.BigEndian.PutUint64(data[2:], 2)
				for i := 0; i < (n-40)/92; i++ {
					data = append(data, smallPacket("10.77.2.1", "10.77.3.1")...)
				}
				h.remember(2, data, meshSmallHeader, at)
				h.pending = meshGap{2, 1}
				enqueueMeshTestGap(h, 2, 2)
				var idle meshIdleRepair
				now := at.Add(80 * time.Millisecond)
				idle.wake(l, 2, now)
				if h.pending.first != 2 || h.pending.last != 2 || idle.waiting != m || h.shortNeed != uint64(len(data)+128) {
					t.Fatal("unarmed head", h.pending, h.shortNeed)
				}
				if mode == "full-threshold" {
					idle.waitCredit(m)
				}
				m.inflight.Store(2400 - h.shortNeed)
				m.signalRepairCredit()
				if len(idle.credit) != 0 {
					t.Fatal("insufficient credit")
				}
				m.inflight.Store(2400 - h.shortNeed - 1)
				m.signalRepairCredit()
				if mode == "full-threshold" {
					if len(idle.credit) != 0 {
						t.Fatal("premature wake")
					}
					idle.stop()
					continue
				}
				select {
				case <-idle.creditSignal():
					wakes++
				default:
					t.Fatal("missed partial pulse")
				}
				switch mode {
				case "stale":
					m.inflight.Store(2390)
					if idle.takeCredit() {
						t.Fatal("stale credit")
					}
					m.inflight.Store(2400 - h.shortNeed - 1)
					m.signalRepairCredit()
					select {
					case <-idle.creditSignal():
					default:
						t.Fatal("lost subscription")
					}
				case "queue":
					l.queue <- new(overlayPacket)
				case "revoke":
					l.allow = func([]byte) bool { return false }
				case "pto":
					m.consecutivePTO.Store(1)
				}
				if !idle.takeCredit() || m.snapshot().GapPartialWake != 1 {
					t.Fatal("credit lost")
				}
				idle.stop()
				idle.wake(l, 2, now.Add(8*time.Millisecond))
				idle.stop()
				if len(c.frames) != 0 {
					t.Fatal("unexpected datagram")
				}
				if stream.buf.Len() > 0 {
					sent++
				}
			}
			t.Logf("eligible=%d wakes=%d sent=%d", count, wakes, sent)
			if count == 0 || ((mode == "partial" || mode == "stale") && sent != count) || (mode != "partial" && mode != "stale" && sent != 0) {
				t.Fatal("unexpected result")
			}
		})
	}
}
