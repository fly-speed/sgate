package vpn

import (
	"testing"
	"time"
)

func TestMeshLocalPrefix(t *testing.T) {
	s, _, l, _ := relayBatchFixture(t)
	l.smallBatch = true
	l.schedule = &meshSmallSchedule{wake: make(chan struct{}, 1)}
	p := smallPacket("10.77.4.1", "10.77.2.1")
	q := append([]byte(nil), p...)
	q[1] = 46 << 2
	var b meshHostBatch
	tail := b.enqueueLocalPrefix(s, [][]byte{p, p, q, p})
	if len(tail) != 1 || len(l.queue) != 3 || len(l.schedule.wake) != 1 {
		t.Fatal(len(tail), len(l.queue), len(l.schedule.wake))
	}
	a, c, d := <-l.queue, <-l.queue, <-l.queue
	if a.queuedAt.IsZero() || a.queuedAt != c.queuedAt || !d.urgent || c.transit {
		t.Fatal("bad priority or batch")
	}
	s.mesh.routes.Store(&meshRouteTable{})
	if len(b.enqueueLocalPrefix(s, tail)) != 1 || len(l.queue) != 0 {
		t.Fatal("route withdrawal ignored")
	}
}

type cadenceProbe struct {
	Device
	local, pressure int
}

func (d *cadenceProbe) meshBatchHint(_ time.Time, local bool) {
	if local {
		d.local++
	} else {
		d.pressure++
	}
}

func TestMeshLocalCadenceBootstrap(t *testing.T) {
	s, _, l, _ := relayBatchFixture(t)
	d := new(cadenceProbe)
	s.dev = d
	l.meshServer, l.meshQUIC, l.smallBatch = s, new(meshQUICMetrics), true
	l.schedule = &meshSmallSchedule{wake: make(chan struct{}, 1)}
	p := smallPacket("10.77.4.1", "10.77.2.1")
	if !l.enqueueSmall(p, false, "") || d.local != 1 {
		t.Fatal("single local packet did not seed TUN feedback")
	}
	p[1] = 46 << 2
	l.enqueueSmall(p, false, "")
	if d.local != 1 {
		t.Fatal("priority packet seeded aggregation")
	}
	l.notifyQueue(false, true, true)
	if d.pressure != 1 {
		t.Fatal("relay did not cap local reads")
	}
	l.meshQUIC.consecutivePTO.Store(1)
	l.notifyQueue(false, true, true)
	l.notifyQueue(false, false, true)
	if d.pressure != 3 || d.local != 1 {
		t.Fatal("PTO did not suppress aggregation")
	}
}
