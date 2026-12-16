package vpn

import (
	"sort"
	"testing"
	"time"
)

// Replay the same link outage timeline against either version. Frames are
// spaced by 10 ms. The reverse path delivers feedback after a 50 ms RTT.
func TestMeshTraceReplay(t *testing.T) {
	t.Run("isolated", func(t *testing.T) { replayMeshTrace(t, false) })
	t.Run("repeated", func(t *testing.T) { replayMeshTrace(t, true) })
}
func replayMeshTrace(t *testing.T, repeated bool) {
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
			w.feedback(l)
			for len(l.probes) > 0 {
				queue[i+5] = append(queue[i+5], <-l.probes)
			}
		}
	}
	sort.Ints(lat)
	if len(lat) < 950 {
		t.Fatal("excessive loss", len(lat))
	}
	t.Logf("sent=1000 received=%d retries=%d delivery_p99_ms=%d", len(lat), m.gapRetries.Load(), lat[(len(lat)*99+99)/100-1])
}
