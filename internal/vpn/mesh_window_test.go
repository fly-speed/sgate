package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshWindow(t *testing.T) {
	t.Run("direct", func(t *testing.T) { testMeshWindow(t, false) })
	t.Run("relay", func(t *testing.T) { testMeshWindow(t, true) })
}

func testMeshWindow(t *testing.T, transit bool) {
	q := newMeshTCPQueue()
	syn := append(meshTestACK(0), 3, 3, 7, 0)
	syn[32], syn[33] = 0x60, 2
	binary.BigEndian.PutUint32(syn[24:], 123)
	q.limitWindow(syn)
	b := queuedTCP(35000)
	k := meshTCPKey(b.data[:b.n])
	if q.windows[k] == nil {
		t.Fatal("SYN not tracked")
	}
	b.n = 44
	b.transit = transit
	b.data[32], b.data[33] = 0x60, 0x12
	copy(b.data[40:], syn[40:])
	binary.BigEndian.PutUint32(b.data[28:], 124)
	q.push(b)
	b.queuedAt = time.Now().Add(-time.Second)
	for range 64 {
		q.push(queuedTCP(35000))
	}
	ack := func(n uint32, win uint16) uint16 {
		p := meshTestACK(n)
		binary.BigEndian.PutUint16(p[34:], win)
		binary.BigEndian.PutUint16(p[36:], 0)
		binary.BigEndian.PutUint16(p[36:], testTCPChecksum(p))
		q.limitWindow(p)
		if testTCPChecksum(p) != 0 {
			t.Fatal("checksum")
		}
		return binary.BigEndian.Uint16(p[34:])
	}
	if ack(500, 6000) != 1280 {
		t.Fatal("backlog did not limit")
	}
	if ack(501, 0) != 0 || ack(502, 64) != 64 {
		t.Fatal("raised window")
	}
	b.queuedAt = time.Now()
	if ack(503, 6000) != 1280 {
		t.Fatal("transient drain released backlog")
	}
	q.windows[k].nextProbe = time.Now().Add(-2 * time.Second)
	if ack(503, 6000) != 6000 {
		t.Fatal("limited healthy flow")
	}
	b.queuedAt = time.Now().Add(-time.Second)
	if ack(631, 6400) != 5999 {
		t.Fatal("shrunk previous right edge")
	}
	q.windows[k].expires = time.Now().Add(-time.Second)
	if ack(700, 6500) != 6500 || q.windows[k] != nil {
		t.Fatal("stale flow")
	}
	for _, opt := range [][]byte{{3, 3, 15, 0}, {3, 2, 4, 0}, {3, 3, 7, 1, 19, 4, 0, 0}, {3, 3, 7, 1, 29, 4, 0, 0}, {3, 3, 7, 1, 3, 3, 7, 0}} {
		p := append(meshTestACK(0), opt...)
		p[32] = byte((len(p)-20)/4) << 4
		if _, ok := meshWindowScale(p); ok {
			t.Fatal("invalid or authenticated SYN")
		}
	}
}

func TestMeshWindowBypass(t *testing.T) {
	q := newMeshTCPQueue()
	syn := append(meshTestACK(0), 3, 3, 7, 0)
	syn[32], syn[33] = 0x60, 2
	q.limitWindow(syn)
	b := queuedTCP(35000)
	k := meshTCPKey(b.data[:b.n])
	w := q.windows[k]
	if w == nil {
		t.Fatal("missing SYN")
	}
	w.nextProbe = time.Now()
	w.budget = 192 << 10
	for _, kind := range []string{"no-synack", "sack", "fragment", "signed", "payload", "ece", "reordered", "rst"} {
		t.Run(kind, func(t *testing.T) {
			p := meshTestACK(500)
			binary.BigEndian.PutUint16(p[34:], 6000)
			w.active = kind != "no-synack"
			switch kind {
			case "sack":
				p = append(p, 1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2)
				p[32] = 0x80
			case "fragment":
				p[6] = 0x20
			case "signed":
				p = append(p, 29, 4, 0, 0)
				p[32] = 0x60
			case "payload":
				p = append(p, 1)
			case "ece":
				p[33] |= 0x40
			case "reordered":
				binary.BigEndian.PutUint32(p[28:], 400)
			case "rst":
				p[33] = 4
			}
			binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
			orig := string(p)
			q.limitWindow(p)
			if string(p) != orig || q.limited != 0 {
				t.Fatal("packet modified")
			}
		})
	}
	if len(q.windows) != 0 {
		t.Fatal("reset retained state")
	}
}

func TestMeshWindowRateWrapAndIdle(t *testing.T) {
	var w meshWindow
	now := time.Now()
	w.updateRate(now, ^uint32(0)-99999)
	w.updateRate(now.Add(100*time.Millisecond), 100)
	if w.rate != 0 {
		t.Fatal("short sample")
	}
	w.updateRate(now.Add(500*time.Millisecond), 100000)
	if w.rate != 400000 {
		t.Fatal(w.rate)
	}
	w.updateRate(now.Add(time.Second), 400000)
	if w.rate != 450000 {
		t.Fatal(w.rate)
	}
	w.updateRate(now.Add(4*time.Second), 500000)
	if w.rate != 0 {
		t.Fatal("idle sample")
	}
}

func TestMeshDirectBudget(t *testing.T) {
	for _, tc := range []struct {
		rate   int64
		rtt    time.Duration
		shared bool
		want   int64
	}{
		{1200000, 50, false, 150000}, {1200000, 20, false, 132000}, {1200000, 50, true, 240000}, {1200000, 200, false, 480000},
		{300000, 50, false, 160 << 10}, {300000, 50, true, 96 << 10},
	} {
		if got := meshDirectBudget(tc.rate, tc.rtt*time.Millisecond, tc.shared, false); got != tc.want {
			t.Fatalf("%+v: got %d", tc, got)
		}
	}
}

func TestMeshStreamMSS(t *testing.T) {
	for _, flags := range []byte{2, 0x12} {
		p := tcpSYN([]byte{2, 4, 5, 180}, false, flags, nil)
		if !clampTCPMSSLimit(p, 1280, 1280) || binary.BigEndian.Uint16(p[42:]) != 1240 || testTCPChecksum(p) != 0 {
			t.Fatal("stream MTU")
		}
		if !clampTCPMSS(p, 1280) || binary.BigEndian.Uint16(p[42:]) != 960 || testTCPChecksum(p) != 0 {
			t.Fatal("datagram MTU")
		}
	}
}

func TestMeshACKPair(t *testing.T) {
	for _, ack := range []uint32{99, 100, 101} {
		a, b := meshTestACK(100), meshTestACK(ack)
		got := coalesceMeshACKs([][]byte{a, b})
		if (len(got) == 1) != (ack > 100) || &got[len(got)-1][0] != &b[0] {
			t.Fatal(ack)
		}
	}
}

func TestMeshWindowDirectStartup(t *testing.T) {
	for _, tc := range []struct {
		name          string
		rate          int64
		advance       uint32
		offered, want uint16
	}{
		{"cold-fast", 0, 300000, 6000, 4096},
		{"cold-small-receiver", 0, 300000, 512, 512},
		{"cold-slow", 0, 20000, 6000, 1280},
		{"established", 1200000, 300000, 6000, 1032},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newMeshTCPQueue()
			for range 40 {
				q.push(queuedTCP(35000))
			}
			f := q.tail
			now := time.Now()
			f.head.queuedAt = now.Add(-time.Second)
			q.windows = map[meshFlowKey]*meshWindow{f.key: {active: true, shift: 7, expires: now.Add(time.Minute), sample: now.Add(-250 * time.Millisecond), rate: tc.rate}}
			p := meshTestACK(tc.advance)
			binary.BigEndian.PutUint16(p[34:], tc.offered)
			binary.BigEndian.PutUint16(p[36:], 0)
			binary.BigEndian.PutUint16(p[36:], testTCPChecksum(p))
			q.limitWindowRTT(p, 50*time.Millisecond)
			if got := binary.BigEndian.Uint16(p[34:]); got != tc.want || testTCPChecksum(p) != 0 {
				t.Fatalf("got window %d, want %d", got, tc.want)
			}
		})
	}
}

func TestMeshMeasuredBudget(t *testing.T) {
	for _, tc := range []struct {
		rate   int64
		ms     int
		shared bool
		want   int64
	}{
		{1200000, 50, false, 132000}, {1200000, 60, false, 156000}, {1200000, 50, true, 240000},
		{1200000, 200, false, 480000}, {300000, 50, false, 160 << 10}, {850000, 50, false, 120 << 10},
	} {
		if got := meshDirectBudget(tc.rate, time.Duration(tc.ms)*time.Millisecond, tc.shared, true); got != tc.want {
			t.Fatalf("%+v got %d", tc, got)
		}
	}
}

func TestMeshWindowBulkPressure(t *testing.T) {
	l := new(overlayLink)
	syn := append(meshTestACK(0), 3, 3, 7, 0)
	syn[32], syn[33] = 0x60, 2
	binary.BigEndian.PutUint32(syn[24:], 123)
	l.limitBulkACK(syn)
	b := queuedTCP(35000)
	b.data[32], b.data[33] = 0x60, 0x12
	copy(b.data[40:], syn[40:])
	binary.BigEndian.PutUint32(b.data[28:], 124)
	l.bulkWindows.confirmWindow(b.data[:44], meshTCPKey(b.data[:44]))
	ack := func(n uint32, win, want uint16) {
		p := meshTestACK(n)
		binary.BigEndian.PutUint16(p[34:], win)
		binary.BigEndian.PutUint16(p[36:], 0)
		binary.BigEndian.PutUint16(p[36:], testTCPChecksum(p))
		l.limitBulkACK(p)
		if testTCPChecksum(p) != 0 || binary.BigEndian.Uint16(p[34:]) != want {
			t.Fatalf("ack %d window %d want %d", n, binary.BigEndian.Uint16(p[34:]), want)
		}
	}
	ack(10, 16384, 16384)
	l.bulkImpaired.Store(true)
	ack(138, 16384, 16383)
	ack(10+1<<20, 16384, 8192)
	l.queue = make(chan *overlayPacket, 6*queueSize)
	for len(l.queue) < cap(l.queue) {
		l.queue <- nil
	}
	ack(10+2<<20, 16384, 4096)
	ack(11+2<<20, 0, 0)
	l.bulkImpaired.Store(false)
	ack(12+2<<20, 16384, 16384)
	if l.bulkClamps.Load() != 3 {
		t.Fatal("wrong pressure counter")
	}
}

func TestMeshWindowWANHeadroom(t *testing.T) {
	q := newMeshTCPQueue()
	b := queuedTCP(35000)
	k := meshTCPKey(b.data[:b.n])
	now := time.Now()
	w := &meshWindow{active: true, shift: 7, expires: now.Add(time.Minute), sample: now}
	q.windows = map[meshFlowKey]*meshWindow{k: w}
	check := func(ack uint32, offer, want uint16) {
		t.Helper()
		p := meshTestACK(ack)
		binary.BigEndian.PutUint16(p[34:], offer)
		binary.BigEndian.PutUint16(p[36:], 0)
		binary.BigEndian.PutUint16(p[36:], testTCPChecksum(p))
		q.limitWindowRTT(p, 200*time.Millisecond)
		if got := binary.BigEndian.Uint16(p[34:]); got != want || testTCPChecksum(p) != 0 {
			t.Fatalf("window %d want %d", got, want)
		}
	}
	check(10, 32000, 4096)
	w.rate = 2 << 20
	check(20, 32000, 9831)
	w.rate = 0
	check(148, 32000, 9830)
	check(159, 50, 50)
	check(160, 0, 0)
	q.wanPressure.Store(true)
	check(161, 32000, 3072)
	w.rate = 2 << 20
	check(162, 32000, 8192)
	w.rate = 0
	check(290, 32000, 8191)
}
