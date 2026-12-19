package vpn

import (
	"encoding/binary"
	"sort"
	"testing"
	"time"
)

func TestMeshFirstLossGuard(t *testing.T) {
	for _, mode := range []string{"lost", "reorder", "steady", "revoked", "congested", "stale", "busy", "full", "pto", "large", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(500, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			c := new(smallCapture)
			l := &overlayLink{meshQUIC: m, conn: c, history: new(meshHistory)}
			if mode == "legacy" {
				l.history = nil
			}
			p := smallPacket("10.77.1.1", "10.77.3.1")
			s := meshSmallSender{priority: mode != "steady"}
			send := func(n int, ms int) {
				binary.BigEndian.PutUint16(p[28:], uint16(ms))
				var packets [][]byte
				for range n {
					packets = append(packets, p)
				}
				if used, e := s.send(l, packets, now.Add(time.Duration(ms)*time.Millisecond)); e != nil || used != n {
					t.Fatal(used, e)
				}
			}
			first := 1
			if mode == "large" {
				first = 3
			}
			send(first, 0)
			next, ms := 1, 10
			switch mode {
			case "revoked":
				l.allow = func([]byte) bool { return false }
			case "congested":
				m.cwnd.Store(1200)
			case "busy":
				l.history.pending = meshGap{1, 2}
			case "full":
				next = 11
			case "stale":
				ms = 30
			case "pto":
				m.consecutivePTO.Store(1)
			}
			send(next, ms)
			ok := mode == "lost" || mode == "reorder"
			if (c.frames[1][1] != 0) != ok || (m.priorityCopies.Load() != 0) != ok {
				t.Fatal("unexpected guard")
			}
			if !ok {
				return
			}
			var w meshSmallWindow
			got, valid := w.decode(c.frames[1], 1280, nil, m)
			if !valid || len(got) != 2 || got[0][29] != 0 || got[1][29] != 10 {
				t.Fatal("guard did not recover first loss")
			}
			if mode == "reorder" {
				got, valid = w.decode(c.frames[0], 1280, nil, m)
				if !valid || len(got) != 0 {
					t.Fatal("duplicate delivery")
				}
			}
			send(1, 20)
			if c.frames[2][1] != 0 {
				t.Fatal("unbounded copies")
			}
			send(1, 100)
			send(1, 110)
			if c.frames[4][1] != 1 || len(c.frames) != 5 {
				t.Fatal("copy budget did not recover")
			}
		})
	}
}

func TestMeshSingleRelayRevocation(t *testing.T) {
	s, from, l, pkts := relayBatchFixture(t)
	var b meshHostBatch
	s.receiveMeshBatch(from, pkts[:1], nil, nil, &b)
	if b.used != 1 || len(l.queue) != 1 {
		t.Fatal("single packet relay missed")
	}
	s.mesh.routes.Store(&meshRouteTable{})
	s.receiveMeshBatch(from, pkts[:1], nil, nil, &b)
	if len(l.queue) != 1 || b.used != 0 {
		t.Fatal("withdrawn route reused")
	}
	overlayPackets.Put(<-l.queue)
}

// One unannounced loss every 500 ms. Only the first copy is lost. A
// selective retransmission takes one feedback RTT after two witnesses;
// a guarded batch needs only the next frame. No link loss hints are set.
func TestMeshFirstLossReplay(t *testing.T) {
	for _, marked := range []bool{false, true} {
		now := time.Unix(100, 0)
		c := new(smallCapture)
		m := new(meshQUICMetrics)
		m.cwnd.Store(64000)
		m.rtt.Store(50000)
		h := &meshHistory{requests: make(chan meshGap, 32)}
		l := &overlayLink{conn: c, meshQUIC: m, history: h, probes: make(chan []byte, 32)}
		var s meshSmallSender
		var w meshSmallWindow
		var lat []int
		requests := map[int][][]byte{}
		p := smallPacket("10.77.1.1", "10.77.2.1")
		seen := map[int]bool{}
		bytes := 0
		for i := 0; i < 1000; i++ {
			for _, b := range requests[i] {
				h.request(b)
			}
			at := now.Add(time.Duration(i) * 10 * time.Millisecond)
			binary.BigEndian.PutUint16(p[28:], uint16(i))
			s.priority = marked && i%50 == 10
			c.frames = c.frames[:0]
			if _, err := s.send(l, [][]byte{p}, at); err != nil {
				t.Fatal(err)
			}
			for j, f := range c.frames {
				bytes += len(f)
				if j == 0 && i%50 == 10 {
					continue
				}
				got, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("invalid")
				}
				for _, v := range got {
					n := int(binary.BigEndian.Uint16(v[28:]))
					if seen[n] || n > i {
						t.Fatal("invalid delivery")
					}
					seen[n] = true
					lat = append(lat, 25+(i-n)*10)
				}
				w.feedbackAt(l, at)
				for len(l.probes) > 0 {
					requests[i+5] = append(requests[i+5], <-l.probes)
				}
			}
		}
		if len(lat) != 1000 {
			t.Fatal(len(lat))
		}
		sort.Ints(lat)
		if marked && (lat[989] != 35 || m.gapRequests.Load() != 0 || m.repairSent.Load() != 20) {
			t.Fatal("priority protection changed")
		}
		if !marked && (lat[989] != 95 || m.gapRequests.Load() != 20 || m.repairSent.Load() != 0) {
			t.Fatal("ordinary traffic changed")
		}
		t.Logf("marked=%t count=%d bytes=%d copies=%d feedback=%d retries=%d p99=%d", marked, len(lat), bytes, m.repairSent.Load(), m.gapRequests.Load(), m.gapRetries.Load(), lat[989])
	}
}
