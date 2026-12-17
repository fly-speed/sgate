package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshProtectionReplay(t *testing.T) {
	for _, mode := range []string{"isolated", "repeat", "after1", "after2", "after3", "burst", "stalled", "timeout", "unknown", "priority", "paused"} {
		t.Run(mode, func(t *testing.T) {
			c := new(smallCapture)
			m := new(meshQUICMetrics)
			if mode != "unknown" {
				m.rtt.Store(50000)
			}
			m.cwnd.Store(64000)
			h := &meshHistory{requests: make(chan meshGap, 4)}
			l := &overlayLink{conn: c, meshQUIC: m, history: h, probes: make(chan []byte, 8)}
			var s meshSmallSender
			var w meshSmallWindow
			start := time.Unix(1000, 0)
			count := 0
			maxDelay, second := 0, 0
			seen := map[int]int{}
			bytes := 0
			queue := map[int][][]byte{}
			for i := 0; i < 400; i++ {
				now := start.Add(time.Duration(i) * 10 * time.Millisecond)
				drop := func(k int) bool {
					return k == 5 || mode == "burst" && k >= 6 && k <= 12 || mode == "repeat" && k == 85 || (mode == "after1" || mode == "priority") && k == 115 || mode == "after2" && k == 205 || mode == "after3" && k == 315
				}
				if drop(i - 5) {
					m.lost.Add(1)
					m.lastLoss.Store(now.UnixNano())
				} else if mode != "stalled" && (mode != "paused" || i < 40) {
					m.acked.Add(1)
				}
				if mode == "timeout" {
					m.consecutivePTO.Store(1)
				}
				for _, b := range queue[i] {
					h.request(b)
				}
				p := smallPacket("10.77.1.1", "10.77.2.1")
				binary.BigEndian.PutUint16(p[28:], uint16(i))
				c.frames = c.frames[:0]
				s.observe(now)
				s.priority = mode == "priority" && i == 115
				if _, err := s.send(l, [][]byte{p, p, p, p}, now); err != nil {
					t.Fatal(err)
				}
				for j, f := range c.frames {
					bytes += len(f)
					if j == 0 && drop(i) {
						continue
					}
					a, ok := w.decode(f, 1280, nil, m)
					if !ok {
						t.Fatal(i)
					}
					for _, q := range a {
						seq := int(binary.BigEndian.Uint16(q[28:]))
						maxDelay = max(maxDelay, (i-seq)*10)
						if seq > 12 {
							second = max(second, (i-seq)*10)
						}
						seen[seq]++
					}
					count += len(a)
					w.feedbackAt(l, now)
					for len(l.probes) > 0 {
						queue[i+5] = append(queue[i+5], <-l.probes)
					}
				}
			}
			t.Logf("%s received=%d copies=%d repairs=%d bytes=%d max_ms=%d later_ms=%d", mode, count, m.repairSent.Load(), m.gapRetries.Load(), bytes, maxDelay, second)
			for seq, n := range seen {
				if n != 4 {
					t.Fatalf("sequence %d delivered %d", seq, n)
				}
			}
			if maxDelay > 130 || second > 70 {
				t.Fatal("delayed replay", maxDelay, second)
			}
			copies := m.repairSent.Load()
			if mode == "isolated" && (copies < 90 || copies > 105) {
				t.Fatal("isolated loss protection", copies)
			}
			switch mode {
			case "priority", "repeat":
				if second != 10 {
					t.Fatal("protected packet not recovered immediately", second)
				}
			case "unknown", "stalled", "timeout", "burst", "paused":
				if copies < 295 {
					t.Fatal("shortened recovery under pressure", copies)
				}
			}
			if count != 1600 || len(seen) != 400 {
				t.Fatal(count)
			}
		})
	}
}

func TestMeshHistoryRotation(t *testing.T) {
	c := new(smallCapture)
	m := new(meshQUICMetrics)
	m.cwnd.Store(64000)
	h := new(meshHistory)
	l := &overlayLink{conn: c, meshQUIC: m, history: h}
	var s meshSmallSender
	now := time.Unix(1000, 0)
	m.lastLoss.Store(now.UnixNano())
	m.lost.Add(1)
	p := smallPacket("10.77.1.1", "10.77.2.1")
	for i := 1; i <= 3*meshHistorySize; i++ {
		binary.BigEndian.PutUint16(p[28:], uint16(i))
		if _, err := s.send(l, [][]byte{p}, now.Add(time.Duration(i)*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if i > 1 && c.frames[i-1][1] != 1 {
			t.Fatalf("missing redundant prefix at %d", i)
		}
	}
	for _, slot := range h.cache {
		if slot.seq <= 2*meshHistorySize || len(slot.data) != meshSmallHeader+len(p) || slot.data[1] != 0 || binary.BigEndian.Uint64(slot.data[2:]) != slot.seq || binary.BigEndian.Uint16(slot.data[meshSmallHeader+28:]) != uint16(slot.seq) {
			t.Fatalf("corrupt retry slot %d", slot.seq)
		}
	}
}
