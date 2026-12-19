package vpn

import (
	"net"
	"testing"
	"time"
)

func TestMeshBacklog(t *testing.T) {
	for _, mode := range []string{"sustained", "reorder", "drained", "replaced", "stale", "isolated", "old-loss", "closed"} {
		t.Run(mode, func(t *testing.T) {
			stats := new(Stats)
			s := &Server{cfg: Config{Stats: stats}}
			m := &meshNetwork{s: s, links: make(map[string]*overlayLink), routeWake: make(chan struct{}, 1)}
			s.mesh = m
			a, b := net.Pipe()
			c := newRecordConnection(a)
			defer b.Close()
			defer c.CloseWithError(0, "test")
			l := newOverlayTransportLink(c, c.control, stats)
			l.multiHop, l.meshServer, l.meshNext = true, s, "c"
			l.meshQUIC = new(meshQUICMetrics)
			m.links["c"] = l
			l.queue = make(chan *overlayPacket, meshBacklogThreshold)
			p := smallPacket("10.77.1.1", "10.77.3.1")
			for i := 0; i < meshBacklogThreshold-1; i++ {
				l.enqueueSmall(p, false, "")
			}
			now := time.Now()
			l.meshQUIC.lastLoss.Store(now.UnixNano())
			if mode != "isolated" {
				l.meshQUIC.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			}
			if mode != "reorder" {
				l.meshQUIC.timeLoss.Store(3)
			}
			if mode == "old-loss" {
				l.quality.stall.timedOut = 3
			}
			l.enqueueSmall(p, false, "")
			l.enqueueSmall(p, false, "")
			l.enqueueSmall(p, true, "a")
			if v := stats.Snapshot(); v.MeshLocalFull != 1 || v.MeshTransitFull != 1 || v.Drops != 2 {
				t.Fatal("queue attribution")
			}
			switch mode {
			case "replaced":
				delete(m.links, "c")
			case "drained":
				<-l.queue
			case "stale":
				now = now.Add(time.Second)
			case "closed":
				c.CloseWithError(0, "test")
			}
			want := mode == "sustained"
			if m.markBacklogsLocked(now) != want || l.quality.outgoing.Degraded != want || m.markBacklogsLocked(now) {
				t.Fatal("degradation or duplicate wake")
			}
			if (stats.Snapshot().MeshBacklogAlarm == 1) != want {
				t.Fatal("alarm counter")
			}
			if mode == "reorder" || mode == "isolated" {
				if len(m.routeWake) > 0 {
					t.Fatal("spurious wake")
				}
			}
		})
	}
}

func TestMeshBacklogRecovery(t *testing.T) {
	for _, mode := range []string{"continuous", "betweenSamples", "drained"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			stats := new(Stats)
			a, z := net.Pipe()
			c := newRecordConnection(a)
			defer z.Close()
			defer c.CloseWithError(0, "test")
			l := newOverlayTransportLink(c, c.control, stats)
			l.meshServer = &Server{cfg: Config{Stats: stats}}
			l.multiHop, l.meshQUIC = true, m
			l.queue = make(chan *overlayPacket, meshBacklogThreshold)
			q := &l.quality
			q.setDegraded(true)
			now := time.Unix(500, 0)
			p := smallPacket("10.77.1.1", "10.77.3.1")
			recovered := 0
			for sec := 0; sec <= 36; sec++ {
				m.acked.Add(50)
				if mode == "continuous" && sec == 1 || mode == "betweenSamples" && sec == 15 {
					for len(l.queue) < cap(l.queue) {
						l.queue <- new(overlayPacket)
					}
					if mode == "betweenSamples" {
						l.enqueueSmall(p, true, "a")
						if stats.meshTransitFull.Load() != 1 {
							t.Fatal("expected full queue")
						}
						for len(l.queue) > 0 {
							<-l.queue
						}
					}
				}
				if mode == "continuous" && sec == 20 {
					for len(l.queue) > 0 {
						<-l.queue
					}
				}
				if q.sampleLinkStall(now.Add(time.Duration(sec)*time.Second), m, nil, l) {
					recovered = sec
					break
				}
			}
			want := map[string]int{"continuous": 35, "betweenSamples": 31, "drained": 16}[mode]
			if recovered != want || q.outgoing.Degraded {
				t.Fatalf("recovered at %d, want %d", recovered, want)
			}
		})
	}
}
