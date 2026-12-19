package vpn

import (
	"testing"
	"time"
)

func TestMeshCarryBudget(t *testing.T) {
	for _, tc := range []string{"merge", "urgent", "old", "reroute", "loss", "gap", "backlog", "disabled", "mixed", "cancel", "interrupt", "deadline"} {
		t.Run(tc, func(t *testing.T) {
			timer := time.NewTimer(time.Hour)
			timer.Stop()
			defer timer.Stop()
			if cap(timer.C) != 0 {
				t.Skip("synchronous timer required")
			}
			l := &overlayLink{queue: make(chan *overlayPacket, 32), wideBatch: true, history: new(meshHistory), meshQUIC: new(meshQUICMetrics), schedule: new(meshSmallSchedule)}
			var items [16]*overlayPacket
			p := smallPacket("10.77.1.1", "10.77.2.1")
			for i := range items {
				q := &overlayPacket{transit: true, n: len(p)}
				copy(q.data[:], p)
				q.data[30] = byte(i)
				items[i] = q
			}
			var c meshCarry
			g := &l.schedule.gate
			defer g.release()
			now := time.Now()
			for _, v := range items {
				v.queuedAt = now
			}
			switch tc {
			case "urgent":
				items[13].urgent = true
			case "old":
				items[12].queuedAt = now.Add(-meshTransitDelay)
			case "reroute":
				items[14].redirects = 1
			case "loss":
				l.meshQUIC.lastLoss.Store(now.UnixNano())
			case "gap":
				l.history.pending = meshGap{first: 1, last: 2}
			case "backlog":
				l.queue <- new(overlayPacket)
			case "disabled":
				items[15].queuedAt = time.Time{}
			case "mixed":
				items[14].n--
			}
			tick := c.hold(l, items[:], timer, now)
			switch tc {
			case "merge", "cancel", "interrupt", "deadline":
				if tick == nil || c.n != 4 {
					t.Fatal("lost suffix")
				}
			default:
				if tick != nil || c.n != 0 {
					t.Fatal("unwanted deferral")
				}
				return
			}
			if tc == "cancel" {
				c.discard()
				if c.n != 0 || c.packets[0] != nil {
					t.Fatal("ownership retained")
				}
				return
			}
			if tc == "interrupt" {
				l.queue <- new(overlayPacket)
				g.notify(l, true, false)
				if !g.immediate {
					t.Fatal("urgency lost")
				}
			}
			if tc == "merge" {
				for i := 0; i < 8; i++ {
					l.queue <- new(overlayPacket)
					g.notify(l, false, true)
				}
				if !g.immediate {
					t.Fatal("missed full frame")
				}
			}
			select {
			case <-tick:
			case <-g.ready:
			case <-time.After(time.Second):
				t.Fatal("stuck carry")
			}
			if !g.release().Equal(now) {
				t.Fatal("queue clock restarted")
			}
			var next [16]*overlayPacket
			if c.take(next[:]) != 4 || c.n != 0 {
				t.Fatal("missing carry")
			}
			for i := 0; i < 4; i++ {
				if next[i] != items[12+i] {
					t.Fatal("reordered")
				}
			}
		})
	}
}
