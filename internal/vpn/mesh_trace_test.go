package vpn

import (
	"sort"
	"testing"
	"time"
)

// Replay the same link outage timeline against either version. Frames are
// spaced by 10 ms. The reverse path delivers feedback after a 50 ms RTT.
func TestMeshTraceReplay(t *testing.T) {
	t.Run("isolated", func(t *testing.T) { replayMeshTrace(t, false, false) })
	t.Run("repeated", func(t *testing.T) { replayMeshTrace(t, true, false) })
}
func TestMeshTraceLostRepair(t *testing.T) { replayMeshTrace(t, false, true) }
func replayMeshTrace(t *testing.T, repeated, lostRepair bool) {
	var delayed [][]byte
	c := new(smallCapture)
	h := &meshHistory{requests: make(chan meshGap, 4)}
	m := new(meshQUICMetrics)
	m.cwnd.Store(65536)
	l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
	var s meshSmallSender
	var w meshSmallWindow
	start := time.Unix(1, 0)
	base := smallPacket("10.77.1.1", "10.77.2.1")
	queue := make(map[int][][]byte)
	var lat []int
	seen := map[int]bool{}
	for i := 0; i < 1000; i++ {
		for _, req := range queue[i] {
			h.request(req)
		}
		base[28], base[29] = byte(i>>8), byte(i)
		c.frames = c.frames[:0]
		if _, err := s.send(l, [][]byte{base}, start.Add(time.Duration(i)*10*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if i >= 100 && i < 160 || i >= 400 && i < 450 || i >= 700 && i < 737 || i == 850 || repeated && (i >= 205 && i < 221 || i >= 490 && i < 500) {
			continue
		}
		if lostRepair && i == 166 {
			if len(c.frames) < 2 {
				t.Fatal("missing first repair")
			}
			c.frames = c.frames[:1]
		}
		if i == 900 {
			delayed = append(delayed, c.frames...)
			continue
		}
		if i == 901 {
			c.frames = append(c.frames, delayed...)
		}
		for _, f := range c.frames {
			group, ok := w.decode(f, 1280, nil, m)
			if !ok {
				t.Fatal("invalid frame")
			}
			for _, p := range group {
				n := int(p[28])<<8 | int(p[29])
				if seen[n] || n > i {
					t.Fatal("duplicate or future", n)
				}
				seen[n] = true
				lat = append(lat, 25+10*(i-n))
			}
			w.feedbackAt(l, start.Add(time.Duration(i)*10*time.Millisecond))
			for len(l.probes) > 0 {
				queue[i+5] = append(queue[i+5], <-l.probes)
			}
		}
	}
	sort.Ints(lat)
	if lostRepair && len(lat) != 1000 || len(lat) < 950 {
		t.Fatal("excessive loss", len(lat))
	}
	t.Logf("sent=1000 received=%d retries=%d delivery_p99_ms=%d", len(lat), m.gapRetries.Load(), lat[(len(lat)*99+99)/100-1])
}

func TestMeshDisjoint(t *testing.T) {
	back := meshRoute{next: "B", path: []string{"B", "A"}}
	if meshDisjoint(back, meshRoute{next: "D", path: []string{"D", "A"}}) || !meshDisjoint(back, meshRoute{next: "D", path: []string{"D"}}) {
		t.Fatal("transit overlap")
	}
}

// An otherwise healthy producer stops sending just as a path goes quiet.
// Simulate the same loss sequence and 50 ms feedback RTT in both runs.
// The baseline writer only looked for requests while sending new packets.
func TestMeshQuietTrace(t *testing.T) {
	for _, lost := range []int{1, 2, 8, 18} {
		for _, idleEnabled := range []bool{false, true} {
			c := new(smallCapture)
			h := &meshHistory{requests: make(chan meshGap, 4)}
			m := new(meshQUICMetrics)
			m.cwnd.Store(65536)
			l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
			var s meshSmallSender
			s.streak = 3
			var w meshSmallWindow
			var idle meshIdleRepair
			start := time.Unix(100, 0)
			received := map[byte]bool{}
			due := map[int][][]byte{}
			until := -1
			read := 0
			for ms := 0; ms <= 1300; ms++ {
				now := start.Add(time.Duration(ms) * time.Millisecond)
				if ms < 400 && ms%10 == 0 {
					p := smallPacket("10.77.1.1", "10.77.2.1")
					p[28] = byte(ms / 10)
					if _, err := s.send(l, [][]byte{p}, now); err != nil {
						t.Fatal(err)
					}
					if idleEnabled {
						idle.sent(&s)
						until = ms + int(idle.tail.Sub(now)/time.Millisecond)
					}
				}
				for _, req := range due[ms] {
					h.request(req)
					if idleEnabled && idle.next(h) != nil {
						h.pending = <-h.requests
						h.expires = now.Add(time.Second)
						h.retry(l, now)
						if h.busy() {
							until = ms + 6
						}
					}
				}
				if ms == until {
					idle.wake(l, s.seq, now)
					until = -1
					if idle.tick != nil {
						until = ms + 6
					}
				}
				for read < len(c.frames) {
					f := c.frames[read]
					read++
					if read <= 40 && read > 40-lost {
						continue
					}
					group, ok := w.decode(f, 1280, nil, m)
					if !ok {
						t.Fatal("invalid datagram")
					}
					for _, p := range group {
						if received[p[28]] {
							t.Fatal("duplicate")
						}
						received[p[28]] = true
					}
					w.feedbackAt(l, now)
					for len(l.probes) > 0 {
						due[ms+50] = append(due[ms+50], <-l.probes)
					}
				}
			}
			idle.stop()
			t.Logf("idle=%t lost_tail=%d delivered=%d/40 repairs=%d", idleEnabled, lost, len(received), len(c.frames)-40)
			if idleEnabled && len(received) != 40 || !idleEnabled && len(received) != 40-lost {
				t.Fatal("unexpected delivery")
			}
		}
	}
}
