package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshBurstRecovery(t *testing.T) {
	c := new(smallCapture)
	h := &meshHistory{requests: make(chan meshGap, 4)}
	m := new(meshQUICMetrics)
	m.cwnd.Store(65536)
	l := &overlayLink{conn: c, history: h, meshQUIC: m, probes: make(chan []byte, 8)}
	now := time.Now()
	var s meshSmallSender
	var w meshSmallWindow
	p := smallPacket("10.77.1.1", "10.77.2.1")
	for i := 0; i < 45; i++ {
		p[28] = byte(i)
		_, err := s.send(l, [][]byte{p}, now.Add(time.Duration(i)*9*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		if i >= 3 && i < 40 {
			continue
		}
		group, ok := w.decode(c.frames[i], 1280, nil, m)
		if !ok || len(group) != 1 {
			t.Fatal(i)
		}
		w.feedback(l)
	}
	for len(l.probes) > 0 {
		h.request(<-l.probes)
	}
	for i := 0; i < 45; i++ {
		h.retry(l, now.Add(time.Duration(45+i)*9*time.Millisecond))
	}
	if m.gapRetries.Load() != 19 || len(c.frames) != 45+19 {
		t.Fatal(m.gapRetries.Load(), len(c.frames))
	}
	j := 3
	for _, b := range c.frames[45:] {
		group, ok := w.decode(b, 1280, nil, m)
		if !ok || len(group) == 0 {
			t.Fatal(j)
		}
		for _, p := range group {
			if int(p[28]) != j {
				t.Fatal(j, p[28])
			}
			if g, _ := w.decode(c.frames[j], 1280, nil, m); len(g) != 0 {
				t.Fatal("duplicate")
			}
			j++
		}
	}
	if j != 40 {
		t.Fatal(j)
	}
}
func TestMeshBurstBounds(t *testing.T) {
	h := &meshHistory{requests: make(chan meshGap, 4)}
	c := new(smallCapture)
	m := new(meshQUICMetrics)
	m.cwnd.Store(65536)
	l := &overlayLink{conn: c, meshQUIC: m, history: h, allow: func([]byte) bool { return false }}
	now := time.Now()
	var s meshSmallSender
	for i := 0; i < 2; i++ {
		s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now)
	}
	bad := make([]byte, 17)
	binary.BigEndian.PutUint64(bad[1:], 1)
	binary.BigEndian.PutUint64(bad[9:], 65)
	h.request(bad)
	if h.busy() {
		t.Fatal("unbounded request")
	}
	h.requests <- meshGap{1, 1}
	h.retry(l, now)
	l.allow = nil
	h.requests <- meshGap{2, 2}
	h.retry(l, now.Add(2*time.Second))
	if len(c.frames) != 2 {
		t.Fatal("expired or revoked batch retried")
	}
}
func TestMeshBurstPriority(t *testing.T) {
	var s meshSmallSchedule
	now := time.Now()
	p := smallPacket("10.77.1.1", "10.77.2.1")
	if s.urgent(p, now) {
		t.Fatal("ordinary packet")
	}
	s.received(p, now)
	p[14], p[18] = p[18], p[14]
	p[21], p[23] = p[23], p[21]
	if !s.urgent(p, now.Add(time.Millisecond)) || s.urgent(p, now.Add(time.Millisecond)) {
		t.Fatal("reply or rate guard")
	}
	p[1] = 46 << 2
	if !s.urgent(p, now) {
		t.Fatal("EF priority")
	}
	if meshSmallDelay(500, false) >= meshSmallDelay(50000, false) || meshSmallDelay(50000, true) >= meshSmallDelay(50000, false) {
		t.Fatal("adaptive window")
	}
}

func TestMeshBurstRouteChange(t *testing.T) {
	nodes, _, dev := meshFixture(t, 3, false, "quic")
	src := nodes[0]
	old, ok := src.mesh.route(nodes[1].cfg.Mesh.ID)
	if !ok || old.link.reroute == nil {
		t.Fatal("missing old link")
	}
	packet := smallPacket(src.cfg.gateway().String(), nodes[2].cfg.gateway().String())
	if old.link.reroute(packet, "", 2) || old.link.reroute(packet, nodes[1].cfg.Mesh.ID, 1) {
		t.Fatal("unbounded or repeated transit redirect")
	}
	// Simulate a packet that was already redirected once, but whose
	// next hop changed again before the second writer drained its queue.
	if !old.link.enqueueIP(packet, false, nil, 1, "") {
		t.Fatal("local return during convergence was dropped")
	}
	select {
	case got := <-dev[2].in:
		if string(got) != string(packet) {
			t.Fatal("changed redirected packet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("return route did not deliver")
	}
	if old.link.allow(packet) || !old.link.reroute(packet, "", 0) {
		t.Fatal("did not transfer stale local packet")
	}
	select {
	case got := <-dev[2].in:
		if string(packet) != string(got) {
			t.Fatal("changed packet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new route did not deliver")
	}
	if old.link.reroute(smallPacket(nodes[1].cfg.gateway().String(), nodes[2].cfg.gateway().String()), "", 0) || old.link.reroute(smallPacket(src.cfg.gateway().String(), nodes[1].cfg.gateway().String()), "", 0) {
		t.Fatal("redirected a foreign source or unchanged hop")
	}
}

func TestMeshBurstBusyFlow(t *testing.T) {
	var schedule meshSmallSchedule
	p := smallPacket("10.77.1.1", "10.77.2.1")
	now := time.Now()
	schedule.received(p, now)
	schedule.received(p, now.Add(10*time.Millisecond))
	p[14], p[18] = p[18], p[14]
	p[21], p[23] = p[23], p[21]
	if schedule.urgent(p, now.Add(11*time.Millisecond)) {
		t.Fatal("bulk exchange caused early flush")
	}
	p[1] = 40 << 2
	if !schedule.urgent(p, now.Add(11*time.Millisecond)) {
		t.Fatal("priority mark ignored")
	}
}

func TestMeshBurstSecondRepairBounds(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		h := &meshHistory{requests: make(chan meshGap, 1)}
		c := new(smallCapture)
		m := new(meshQUICMetrics)
		m.cwnd.Store(65536)
		m.rtt.Store(50000)
		l := &overlayLink{conn: c, meshQUIC: m, history: h}
		now := time.Now()
		var s meshSmallSender
		if _, err := s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
			t.Fatal(err)
		}
		for _, ms := range []int{10, 20, 100, 200} {
			if revoked && ms >= 100 {
				l.allow = func([]byte) bool { return false }
			}
			h.requests <- meshGap{1, 1}
			h.retry(l, now.Add(time.Duration(ms)*time.Millisecond))
			if ms == 20 && len(c.frames) != 2 {
				t.Fatal("premature second retry")
			}
		}
		if revoked && len(c.frames) != 2 || !revoked && len(c.frames) != 3 {
			t.Fatalf("revoked=%v sent=%d", revoked, len(c.frames))
		}
	}
}

func TestMeshSmallAlignedDeadline(t *testing.T) {
	for i := time.Duration(0); i < 30*time.Millisecond; i += time.Microsecond {
		d := meshAlignedDelay(i, 14*time.Millisecond)
		if d < 12*time.Millisecond || d > 14*time.Millisecond {
			t.Fatal(d)
		}
	}
}

func TestMeshIdleTail(t *testing.T) {
	for _, mode := range []string{"lost", "received", "expired", "revoked", "congested", "missing middle"} {
		t.Run(mode, func(t *testing.T) {
			c := new(smallCapture)
			h := &meshHistory{requests: make(chan meshGap, 4)}
			m := new(meshQUICMetrics)
			m.cwnd.Store(65536)
			l := &overlayLink{conn: c, history: h, meshQUIC: m}
			var s meshSmallSender
			var idle meshIdleRepair
			defer idle.stop()
			var w meshSmallWindow
			now := time.Now()
			s.streak = 3
			for i := 0; i < 10; i++ {
				p := smallPacket("10.77.1.1", "10.77.2.1")
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
				idle.sent(&s)
				if (mode == "received" || i < 8) && !(mode == "missing middle" && i >= 2 && i <= 4) {
					w.decode(c.frames[i], 1280, nil, m)
				}
				now = now.Add(10 * time.Millisecond)
			}
			now = now.Add(55 * time.Millisecond)
			if mode == "revoked" {
				l.allow = func([]byte) bool { return false }
			}
			if mode == "expired" {
				now = now.Add(time.Second)
			}
			if mode == "congested" {
				m.cwnd.Store(0)
			}
			if mode == "missing middle" {
				h.requests <- meshGap{3, 5}
				h.pending = <-idle.next(h)
				h.expires = now.Add(time.Second)
				h.retry(l, now)
				for i := 0; i < 3; i++ {
					idle.next(h)
					now = now.Add(7 * time.Millisecond)
					idle.wake(l, s.seq, now)
				}
			} else {
				idle.wake(l, s.seq, now)
			}
			if idle.tick != nil {
				t.Fatal("unexpected recurring timer")
			}
			count := 0
			for _, f := range c.frames[10:] {
				group, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("invalid frame")
				}
				count += len(group)
			}
			want := map[string]int{"lost": 2, "missing middle": 5}[mode]
			if count != want {
				t.Fatalf("got %d want %d", count, want)
			}
			if want == 0 && mode != "received" && len(c.frames) != 10 {
				t.Fatal("unauthorized, stale or congested tail")
			}
		})
	}
}

func TestMeshFeedbackLostTwice(t *testing.T) {
	// One request per round for the entire contiguous hole. On a
	// partial recovery only request the sequences that are still missing.
	for _, recoveredThrough := range []uint64{2, 5, 8} {
		var w meshSmallWindow
		m := new(meshQUICMetrics)
		l := &overlayLink{meshQUIC: m, probes: make(chan []byte, 10)}
		now := time.Unix(1, 0)
		for i := uint64(1); i <= 60; i++ {
			if i >= 3 && i <= 8 {
				continue
			}
			w.accept(i)
			w.feedbackAt(l, now.Add(time.Duration(i)*time.Millisecond*10))
			if i == 30 {
				for n := uint64(3); n <= recoveredThrough; n++ {
					w.accept(n)
				}
			}
		}
		want := []meshGap{{3, 8}, {3, 8}}
		if recoveredThrough < 8 {
			want = append(want, meshGap{recoveredThrough + 1, 8})
		}
		if len(l.probes) != len(want) {
			t.Fatalf("recovered through %d, probes=%d", recoveredThrough, len(l.probes))
		}
		for i, gap := range want {
			b := <-l.probes
			if len(b) != 17 || b[0] != meshGapType || binary.BigEndian.Uint64(b[1:]) != gap.first || binary.BigEndian.Uint64(b[9:]) != gap.last {
				t.Fatalf("round %d: got %x, want %+v", i, b, gap)
			}
		}
	}
}

func TestMeshBurstPairGuards(t *testing.T) {
	for _, mode := range []string{"combined", "revoked", "oversize", "tooMany", "expired"} {
		t.Run(mode, func(t *testing.T) {
			c := new(smallCapture)
			h := &meshHistory{requests: make(chan meshGap, 1)}
			l := &overlayLink{conn: c, history: h, meshQUIC: new(meshQUICMetrics)}
			l.meshQUIC.cwnd.Store(65536)
			now := time.Now()
			var s meshSmallSender
			var packets [][]byte
			size, count := 92, 1
			if mode == "oversize" {
				count = 6
			}
			if mode == "tooMany" {
				size, count = 40, 9
			}
			for i := 0; i < count; i++ {
				p := smallPacket("10.77.1.1", "10.77.2.1")[:size]
				binary.BigEndian.PutUint16(p[2:], uint16(size))
				packets = append(packets, p)
			}
			for i := 0; i < 2; i++ {
				packets[0][28] = byte(i)
				if n, err := s.send(l, packets, now); err != nil || n != count {
					t.Fatal(n, err)
				}
			}
			if mode == "expired" {
				h.cache[2].when = now.Add(-2 * time.Second)
			}
			if mode == "revoked" {
				l.allow = func(p []byte) bool { return p[28] == 0 }
			}
			h.requests <- meshGap{1, 2}
			h.retry(l, now)
			if len(c.frames) != 3 {
				t.Fatal(len(c.frames))
			}
			var w meshSmallWindow
			got, ok := w.decode(c.frames[2], 1280, nil, l.meshQUIC)
			want := count
			if mode == "combined" {
				want *= 2
			}
			if !ok || len(got) != want || got[0][28] != 0 {
				t.Fatal(len(got), ok)
			}
			h.retry(l, now.Add(10*time.Millisecond))
			expect := 3
			if mode == "oversize" || mode == "tooMany" {
				expect++
			}
			if len(c.frames) != expect {
				t.Fatal(len(c.frames))
			}
		})
	}
}

func TestMeshBurstBlockedPoll(t *testing.T) {
	m := new(meshQUICMetrics)
	m.cwnd.Store(3209)
	m.inflight.Store(3285)
	for rtt, want := range map[uint64]time.Duration{0: 6, 10000: 6, 40000: 10, 55000: 13, 300000: 20} {
		m.rtt.Store(rtt)
		if got := meshRepairPoll(m); got/time.Millisecond != want {
			t.Fatalf("%d: %v", rtt, got)
		}
	}
	m.inflight.Store(0)
	if meshRepairPoll(m) != 6*time.Millisecond {
		t.Fatal("slow after recovery")
	}
}

func TestMeshBurstFeedbackTail(t *testing.T) {
	for _, tc := range []struct {
		name        string
		arrivals    []uint64
		first, last uint64
	}{
		{"isolated", []uint64{1, 3}, 0, 0},
		{"reordered", []uint64{1, 3, 2, 4}, 0, 0},
		{"paired", []uint64{1, 4, 5}, 2, 3},
		{"copyRecovered", []uint64{1, 3, 4}, 2, 2},
		{"bounded", []uint64{1, 66}, 2, 65},
		{"full", []uint64{1, 67}, 2, 65},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
			var w meshSmallWindow
			now := time.Now()
			for _, n := range tc.arrivals {
				w.accept(n)
				w.feedbackAt(l, now)
			}
			if tc.first == 0 {
				if len(l.probes) != 0 {
					t.Fatal("unnecessary feedback")
				}
				return
			}
			want := 1
			if tc.name == "full" {
				want = 2
			}
			if len(l.probes) != want {
				t.Fatal(len(l.probes))
			}
			b := <-l.probes
			if want == 2 {
				suffix := <-l.probes
				if binary.BigEndian.Uint64(suffix[1:]) != 66 || binary.BigEndian.Uint64(suffix[9:]) != 66 {
					t.Fatal(suffix)
				}
			}
			if binary.BigEndian.Uint64(b[1:]) != tc.first || binary.BigEndian.Uint64(b[9:]) != tc.last {
				t.Fatal(b)
			}
		})
	}
}

func TestMeshAdmissionRechecksRepairAge(t *testing.T) {
	now := time.Now()
	for _, wait := range []time.Duration{time.Millisecond, 150 * time.Millisecond} {
		c := new(smallCapture)
		h := &meshHistory{requests: make(chan meshGap, 4)}
		m := new(meshQUICMetrics)
		m.cwnd.Store(65536)
		l := &overlayLink{conn: c, history: h, meshQUIC: m}
		reads := 0
		s := meshSmallSender{clock: func() time.Time {
			reads++
			if len(c.frames) != 2 {
				t.Fatal("checked before admission")
			}
			return now.Add(wait)
		}}
		p := [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}
		if _, err := s.send(l, p, now.Add(-900*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		h.requests <- meshGap{first: 1, last: 1}
		if _, err := s.send(l, p, now); err != nil {
			t.Fatal(err)
		}
		if reads != 1 || !h.cache[2].when.Equal(now) || !s.saved.Equal(now) {
			t.Fatal("incorrect clock or history age")
		}
		if (len(c.frames) == 3) != (wait < 100*time.Millisecond) || (m.gapExpired.Load() == 1) != (wait > 100*time.Millisecond) {
			t.Fatal(wait, len(c.frames), m.gapExpired.Load())
		}
	}
}
