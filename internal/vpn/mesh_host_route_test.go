package vpn

import (
	"strings"
	"testing"
	"time"
)

func TestMeshHostPolicy(t *testing.T) {
	var p meshHostPolicy
	now := time.Now()
	check := func(ms, bp, n, w int) {
		t.Helper()
		for i := 0; i < n; i++ {
			now = now.Add(5 * time.Second)
			p.observe(ms, bp, now)
		}
		if p.window != w {
			t.Fatalf("%d ms %d bp got %d want %d", ms, bp, p.window, w)
		}
	}
	check(30, 800, 2, 0)
	check(170, -1, 1, 128)
	check(190, 220, 1, 192)
	check(190, 480, 1, 384)
	check(190, -1, 12, 384)
	check(190, 0, 4, 384)
	check(190, 0, 1, 128)
	check(85, 0, 6, 128)
	check(40, 0, 5, 0)
	var q meshQuality
	q.seedWAN(180 * time.Millisecond)
	if q.edgeCost() != 210 || q.outgoing.Seq == 0 {
		t.Fatal(q.outgoing)
	}
	q.peer.Degraded = true
	if q.edgeCost() != meshMaxCost {
		t.Fatal("seed obscured alarm")
	}
}
func TestMeshHostRoutes(t *testing.T) {
	const dst = "10.77.2.1"
	path := dst + " dev sgate0 src 10.77.5.1 uid 0"
	existing := ""
	cmd := ""
	h := meshHostRoutes{"sgate0", "10.77.5.1", map[string]int{}, func(a ...string) (string, error) {
		switch a[0] {
		case "show":
			return existing, nil
		case "get":
			return path, nil
		}
		cmd = strings.Join(a, " ")
		existing = cmd
		return "", nil
	}}
	check := func(w int, expect string) {
		t.Helper()
		cmd = ""
		if err := h.sync(dst, w); err != nil || !strings.Contains(cmd, expect) || expect == "" && cmd != "" {
			t.Fatal(err, cmd)
		}
	}
	existing = dst + " dev eth0"
	check(384, "")
	existing = ""
	path = "via router"
	check(384, "")
	path = dst + " dev sgate0 src 10.77.5.1 uid 0"
	check(384, "initcwnd 384 congctl cubic rto_min 1200ms")
	check(384, "")
	check(64, "change ")
	check(0, "del ")
	existing = ""
	check(meshInnerCubic, "metric 4775 congctl cubic")
	if strings.Contains(cmd, "initcwnd") || strings.Contains(cmd, "rto_min") {
		t.Fatal(cmd)
	}
	check(meshInnerCubic, "")
	check(128, "change ")
	check(meshInnerCubic, "change ")
	check(0, "del ")
	existing = ""
	check(192, "add ")
	existing = dst + " dev sgate0 proto static"
	check(0, "")
}

func TestMeshHostWANPrice(t *testing.T) {
	now := time.Now()
	q := meshQuality{local: MeshQualitySnapshot{RTTMS: 220, LossBP: 900}, bulkSocket: &recordConnection{}}
	q.stall.tcpReply = now
	if q.wanDeliveryScore(400, 500, now) != 265 || q.wanDeliveryScore(400, 80, now) != 400 || q.wanDeliveryScore(400, 500, now.Add(7*time.Second)) != 400 {
		t.Fatal("incorrect WAN protection")
	}
	q.local.QueueMS = 21
	if q.wanDeliveryScore(400, 500, now) != 400 {
		t.Fatal("backlog masked")
	}
}

func TestMeshHostCleanBulk(t *testing.T) {
	now := time.Now()
	q := meshQuality{bulkSocket: new(recordConnection)}
	s := meshSample{at: now, bytes: 2 << 20, rtt: 190 * time.Millisecond}
	q.noteBulkDelivery(meshSample{}, s, 0)
	if q.hostLoss(now, 500) != 0 || q.hostLoss(now.Add(91*time.Second), 500) != 500 {
		t.Fatal("control loss protection")
	}
	q.noteBulkDelivery(s, s, 200)
	if q.hostLoss(now, 200) != 200 {
		t.Fatal("payload loss masked")
	}
	q.noteBulkDelivery(meshSample{}, s, 0)
	q.bulkLoss(new(recordConnection), s)
	if q.hostLoss(now, 500) != 500 {
		t.Fatal("stale socket")
	}
}

func TestMeshHostEarlyLoss(t *testing.T) {
	m := &meshNetwork{hostWake: make(chan struct{}, 1)}
	l := new(overlayLink)
	s := meshSample{at: time.Now(), sent: 30, lost: 4, rtt: 20 * time.Millisecond}
	m.seedHostLocked(l, s)
	if len(m.hostWake) != 0 || l.quality.host.window != 0 {
		t.Fatal("LAN")
	}
	s.rtt = 170 * time.Millisecond
	s.lost = 1
	m.seedHostLocked(l, s)
	if l.quality.host.window != 128 || l.bulkImpaired.Load() {
		t.Fatal("isolated loss")
	}
	s.lost = 4
	m.seedHostLocked(l, s)
	s.lost = 0
	m.seedHostLocked(l, s)
	if l.quality.host.window != 384 || !l.bulkImpaired.Load() || len(m.hostWake) != 1 {
		t.Fatal("WAN")
	}
}

func TestMeshInnerCubicScope(t *testing.T) {
	l := &overlayLink{wire: "quic", meshQUIC: new(meshQUICMetrics), meshTCP: new(meshTCPStream)}
	if l.hostPolicy("b", "b") != meshInnerCubic || l.hostPolicy("b", "") != 0 || l.hostPolicy("a", "b") != 0 {
		t.Fatal("peer scope")
	}
	l.meshTCP = nil
	if l.hostPolicy("b", "b") != 0 {
		t.Fatal("datagram-only peer")
	}
	l.wire = "tcp"
	l.quality.host.window = 128
	if l.hostPolicy("b", "b") != 128 {
		t.Fatal("TCP transport changed")
	}
}

func TestMeshInnerCubicAdaptive(t *testing.T) {
	var h meshHostPolicy
	h.observeQUIC(60, 500)
	if h.innerCubic {
		t.Fatal("short path")
	}
	h.observeQUIC(160, 500)
	for range 7 {
		h.observeQUIC(160, 20)
	}
	h.observeQUIC(160, -1)
	if !h.innerCubic {
		t.Fatal("premature exit")
	}
	h.observeQUIC(160, 20)
	h.observeQUIC(160, -1)
	if h.innerCubic {
		t.Fatal("idle reactivated clean path")
	}
	var cold meshHostPolicy
	cold.observeQUIC(165, -1)
	if !cold.innerCubic {
		t.Fatal("cold WAN")
	}
}
