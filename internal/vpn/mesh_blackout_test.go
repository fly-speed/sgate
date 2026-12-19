package vpn

import (
	"testing"
	"time"
)

// Relative send times (us) of 82 unmatched outer datagrams. Model one
// protected frame per datagram; no payload or peer identifiers retained.
// Keep RTT low to model a fresh RTT sample after the outage.
func TestMeshBlackoutFeedback(t *testing.T) {
	offsets := []int{
		0, 15034, 31034, 46629, 61895, 77704, 92907, 105912, 120718, 135771,
		151614, 167576, 183633, 198785, 213092, 225924, 241343, 257188, 272829, 288146,
		304101, 320031, 335701, 350821, 366046, 378401, 393937, 409661, 425553, 441122,
		456917, 472024, 487293, 503416, 508097, 513480, 518518, 535027, 550299, 565299,
		581803, 597165, 612897, 628021, 644249, 659557, 674929, 681989, 690096, 706178,
		721029, 737413, 752548, 765570, 780947, 795759, 812213, 827387, 842482, 859066,
		874674, 889336, 901731, 916896, 933325, 949052, 964249, 979318, 991699, 1007324,
		1012286, 1023807, 1038451, 1052949, 1065348, 1081775, 1097942, 1112205, 1129116, 1143411,
		1159899, 1174567,
	}
	for _, tc := range []struct {
		name         string
		loss, revoke bool
		delay        time.Duration
		want         int
	}{
		{"noEvidence", false, false, 100 * time.Millisecond, 62},
		{"burst", true, false, 100 * time.Millisecond, 82},
		{"revoke", true, true, 100 * time.Millisecond, 0},
		{"stale", true, false, 2 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := new(smallCapture)
			m := new(meshQUICMetrics)
			m.rtt.Store(70000)
			m.cwnd.Store(65536)
			h := newMeshHistory(m)
			l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
			var s meshSmallSender
			var w meshSmallWindow
			base := time.Unix(300, 0)
			p := smallPacket("10.77.1.1", "10.77.2.1")
			for i, off := range append(append([]int{-15000}, offsets...), 1190000) {
				p[28] = byte(i)
				now := base.Add(time.Duration(off) * time.Microsecond)
				if _, err := s.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
				if i == 0 || i == 83 {
					if _, ok := w.decode(c.frames[i], 1280, nil, m); !ok {
						t.Fatal(i)
					}
					w.feedbackAt(l, now)
				}
			}
			if len(l.probes) != 2 {
				t.Fatal("expected two ranges", len(l.probes))
			}
			for len(l.probes) > 0 {
				h.request(<-l.probes)
			}
			start := base.Add(1190*time.Millisecond + tc.delay)
			if tc.loss {
				m.lastLoss.Store(start.UnixNano())
				m.previousLoss.Store(start.Add(-time.Millisecond).UnixNano())
			}
			if tc.revoke {
				l.allow = func([]byte) bool { return false }
			}
			for i := 0; i < 90; i++ {
				h.retry(l, start.Add(time.Duration(i)*6*time.Millisecond))
			}
			seen := map[byte]bool{}
			for _, f := range c.frames[84:] {
				group, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("invalid repair")
				}
				for _, q := range group {
					if seen[q[28]] || q[28] < 1 || q[28] > 82 {
						t.Fatal(q[28])
					}
					seen[q[28]] = true
				}
			}
			t.Logf("recovered %d/82", len(seen))
			if len(seen) != tc.want {
				t.Fatal(len(seen))
			}
		})
	}
}

func TestMeshBlackoutRange(t *testing.T) {
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	l := &overlayLink{history: h, meshQUIC: m}
	start := time.Unix(100, 0)
	now := start.Add(1300 * time.Millisecond)
	h.pending = meshGap{1, 32}
	for i := 1; i <= 33; i++ {
		h.cache[i] = meshHistoryFrame{seq: uint64(i), when: start.Add(time.Duration(i) * 10 * time.Millisecond)}
	}
	m.lastBlackoutPTO.Store(start.UnixNano())
	if h.cache[1].blackout(l, 1, now) {
		t.Fatal("previous outage")
	}
	m.lastBlackoutPTO.Store(start.Add(time.Second).UnixNano())
	if !h.cache[1].blackout(l, 1, now) {
		t.Fatal("double PTO")
	}
	m.lastBlackoutPTO.Store(0)
	if !h.cache[32].blackout(l, 32, now.Add(300*time.Millisecond)) {
		t.Fatal("lost tail")
	}
	h.pending = meshGap{33, 33}
	if h.cache[33].blackout(l, 33, now) {
		t.Fatal("unrequested successor")
	}
}

func TestMeshBlackoutSplitTail(t *testing.T) {
	now := time.Unix(300, 0)
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	l := &overlayLink{history: h, meshQUIC: m}
	for seq := uint64(1); seq <= 132; seq++ {
		h.cache[seq] = meshHistoryFrame{seq: seq, when: now.Add(time.Duration(seq-1)*6*time.Millisecond - 1600*time.Millisecond)}
	}
	for _, tc := range []struct {
		start, last uint64
		age         time.Duration
		want        bool
	}{
		{65, 70, time.Millisecond, true}, {66, 70, time.Millisecond, false}, {65, 70, 81 * time.Millisecond, false}, {65, 129, time.Millisecond, false}, {65, 70, -time.Millisecond, false},
	} {
		h.blackoutRun = meshGap{1, 64}
		h.pending = meshGap{tc.start, tc.last}
		h.cache[64].lastRetry = now.Add(-tc.age)
		if got := h.cache[tc.start].blackout(l, tc.start, now); got != tc.want {
			t.Fatalf("%+v got %v", tc, got)
		}
		if tc.want && !h.cache[tc.last].blackout(l, tc.last, now.Add(100*time.Millisecond)) {
			t.Fatal("tail lost")
		}
	}
}
