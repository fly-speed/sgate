package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshStreamHead(t *testing.T) {
	for _, mode := range []string{"burst", "fast-credit", "retire", "stale", "silent", "pto", "revoked", "failed", "fresh", "sparse", "unknown", "queue", "legacy", "expired", "reused"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(900, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(2400)
			m.inflight.Store(1950)
			m.acked.Store(15)
			m.rtt.Store(60000)
			h := newMeshHistory(m)
			r := new(meshRepairTestStream)
			h.reliable = r
			h.witness = true
			c := new(smallCapture)
			l := &overlayLink{conn: c, meshQUIC: m, history: h, queue: make(chan *overlayPacket, 1)}
			for seq := uint64(1); seq <= 3; seq++ {
				data := make([]byte, meshSmallHeader)
				data[0] = meshSmallType
				binary.BigEndian.PutUint64(data[2:], seq)
				count := 11
				if seq == 3 {
					count = 1
				}
				for i := 0; i < count; i++ {
					data = append(data, smallPacket("10.77.3.1", "10.77.2.1")...)
				}
				h.remember(seq, data, meshSmallHeader, now.Add(-150*time.Millisecond))
			}
			h.pending = meshGap{1, 3}
			h.expires = now.Add(930 * time.Millisecond)
			m.lastLoss.Store(now.Add(-80 * time.Millisecond).UnixNano())
			m.previousLoss.Store(now.Add(-90 * time.Millisecond).UnixNano())
			switch mode {
			case "retire":
				h.marked = 3
				m.previousLoss.Store(0)
			case "stale":
				h.cache[1].when = now.Add(-meshDrainTTL)
			case "silent":
				m.acked.Store(0)
			case "pto":
				m.consecutivePTO.Store(1)
			case "revoked":
				l.allow = func([]byte) bool { return false }
			case "failed":
				r.short = true
			case "fresh":
				h.expires = now.Add(time.Second)
			case "sparse":
				m.previousLoss.Store(0)
			case "unknown":
				m.rtt.Store(0)
			case "queue":
				l.queue <- new(overlayPacket)
			case "legacy":
				h.witness = false
			case "expired":
				h.expires = now
			case "reused":
				h.cache[1].seq = 1 + meshHistorySize
			}
			h.retry(l, now)
			if len(c.frames) != 0 {
				t.Fatal("unexpected datagram under pressure")
			}
			if mode == "fast-credit" {
				m.latestRTT.Store(160000)
				m.timeLossAt.Store(now.UnixNano())
				m.priorTimeLossAt.Store(now.Add(-50 * time.Millisecond).UnixNano())
				m.acked.Add(3)
				h.retry(l, now.Add(80*time.Millisecond))
				if h.pending.first != 2 {
					t.Fatal("early credit without four ACKs")
				}
				m.acked.Add(1)
				h.retry(l, now.Add(86*time.Millisecond))
				if h.pending.first != 3 || m.gapStreamHead.Load() != 2 {
					t.Fatal("did not recover burst on fresh ACKs")
				}
				return
			}
			if mode != "burst" && mode != "retire" {
				if r.buf.Len() != 0 || m.gapStreamHead.Load() != 0 {
					t.Fatal("unexpected send")
				}
				if mode == "failed" && (!r.closed || h.pending.first != 1) {
					t.Fatal("lost unsent head")
				}
				return
			}
			h.retry(l, now.Add(61*time.Millisecond))
			if h.pending.first != 2 || m.gapStreamHead.Load() != 1 {
				t.Fatal("spent same ACK twice")
			}
			m.acked.Add(2)
			m.latestRTT.Store(90000)
			h.retry(l, now.Add(75*time.Millisecond))
			if h.pending.first != 2 {
				t.Fatal("admitted before measured RTT")
			}
			h.retry(l, now.Add(91*time.Millisecond))
			h.retry(l, now.Add(98*time.Millisecond))
			if m.gapStreamHead.Load() != 2 || m.gapRetries.Load() != 3 {
				t.Fatal("queue did not drain", h.pending, m.snapshot())
			}
			var got int
			readMeshRepairs(&r.buf, func(batch [][]byte) {
				for _, frame := range batch {
					got++
					if binary.BigEndian.Uint64(frame[2:]) != uint64(got) {
						t.Fatal("order")
					}
				}
			})
			if got != 3 {
				t.Fatal("missing records", got)
			}
		})
	}
}

func TestMeshStreamExpiryAccounting(t *testing.T) {
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	now := time.Unix(123, 0)
	l := &overlayLink{meshQUIC: m, history: h}
	h.cache[1] = meshHistoryFrame{seq: 1, streamed: true}
	h.cache[2] = meshHistoryFrame{seq: 2, lastRetry: now}
	h.cache[3] = meshHistoryFrame{seq: 3 + meshHistorySize, streamed: true}
	h.pending = meshGap{1, 3}
	h.expires = now
	h.retry(l, now)
	if m.gapUncovered.Load() != 2 || m.gapExpired.Load() != 3 || m.snapshot().GapStreamExpired != 1 {
		t.Fatal("incorrect expiry classification")
	}
	h.remember(1+meshHistorySize, make([]byte, meshSmallHeader), meshSmallHeader, now)
	if h.cache[1].streamed {
		t.Fatal("reused stream admission")
	}
}

func TestMeshStreamHeadShortPair(t *testing.T) {
	for _, mode := range []string{"pair", "denied", "stale", "partial", "separate", "tooLarge", "slow", "slowDenied", "slowMarked", "slowOld", "slowCredit",
		"triple", "thirdDenied", "thirdOld", "thirdLarge", "thirdPartial", "thirdCredit", "thirdRetired"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(900, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(2400)
			m.inflight.Store(2399)
			m.acked.Store(12)
			m.rtt.Store(60000)
			m.lastLoss.Store(now.Add(-80 * time.Millisecond).UnixNano())
			m.previousLoss.Store(now.Add(-90 * time.Millisecond).UnixNano())
			h := newMeshHistory(m)
			r := new(meshRepairTestStream)
			h.witness, h.reliable = true, r
			l := &overlayLink{meshQUIC: m, history: h, conn: new(smallCapture)}
			for seq := uint64(1); seq <= 3; seq++ {
				data := make([]byte, meshSmallHeader)
				data[0] = meshSmallType
				binary.BigEndian.PutUint64(data[2:], seq)
				n := 3
				if mode == "tooLarge" && seq == 2 {
					n = 9
				}
				if mode == "thirdLarge" && seq == 3 {
					n = 6
				}
				for range n {
					p := smallPacket("10.77.3.1", "10.77.2.1")
					p[28] = byte(seq)
					data = append(data, p...)
				}
				h.remember(seq, data, meshSmallHeader, now.Add(-150*time.Millisecond))
			}
			h.pending = meshGap{1, 3}
			h.expires = now.Add(930 * time.Millisecond)
			want := uint64(1)
			switch mode {
			case "triple", "thirdDenied", "thirdOld", "thirdLarge", "thirdPartial", "thirdCredit", "thirdRetired":
				m.rtt.Store(220000)
				m.timeLossAt.Store(m.lastLoss.Load())
				m.priorTimeLossAt.Store(m.previousLoss.Load())
				want = 2
				switch mode {
				case "triple":
					want = 3
				case "thirdDenied":
					l.allow = func(p []byte) bool { return p[28] != 3 }
				case "thirdOld":
					h.cache[3].when = now.Add(-meshDrainTTL)
				case "thirdPartial":
					r.short, want = true, 0
				case "thirdCredit":
					m.lossACKs.Store(9)
				case "thirdRetired":
					h.marked = 3
				}
			case "slow", "slowDenied", "slowMarked", "slowOld", "slowCredit":
				m.rtt.Store(220000)
				m.timeLossAt.Store(m.lastLoss.Load())
				m.priorTimeLossAt.Store(m.previousLoss.Load())
				h.cache[1].when = now.Add(-390 * time.Millisecond)
				h.cache[2].when = now.Add(-380 * time.Millisecond)
				switch mode {
				case "slow":
					want = 2
				case "slowDenied":
					l.allow = func(p []byte) bool { return p[28] != 2 }
				case "slowMarked":
					h.marked = 3
				case "slowOld":
					h.cache[1].when = now.Add(-440 * time.Millisecond)
				case "slowCredit":
					m.lossACKs.Store(10)
				}
			case "pair":
				want = 2
			case "denied":
				l.allow = func(p []byte) bool { return p[28] != 2 }
			case "stale":
				h.cache[2].when = now.Add(-meshDrainTTL)
			case "partial":
				r.short = true
				want = 0
			case "separate":
				h.pending.last = 1
			}
			h.retry(l, now)
			if h.pending.first != want+1 || m.gapReliable.Load() != want || m.gapStreamHead.Load() != min(want, 1) {
				t.Fatal("bad admission", h.pending, m.gapReliable.Load())
			}
			for seq := uint64(1); seq <= 3; seq++ {
				if h.cache[seq].streamed != (seq <= want) {
					t.Fatal("wrong stream state")
				}
			}
			if want == 0 {
				return
			}
			got := uint64(0)
			readMeshRepairs(&r.buf, func(group [][]byte) {
				for _, frame := range group {
					got++
					if binary.BigEndian.Uint64(frame[2:]) != got {
						t.Fatal("bad order")
					}
				}
			})
			if got != want {
				t.Fatal("wire records", got)
			}
		})
	}
}
