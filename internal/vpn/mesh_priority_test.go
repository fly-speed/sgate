package vpn

import (
	"testing"
	"time"
)

func TestMeshPairedTail(t *testing.T) {
	for _, mode := range []string{"pair", "short", "deny"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			stream := &meshRepairTestStream{short: mode == "short"}
			c := new(smallCapture)
			m := new(meshQUICMetrics)
			m.cwnd.Store(4800)
			h := &meshHistory{reliable: stream}
			l := &overlayLink{conn: c, meshQUIC: m, history: h}
			var s meshSmallSender
			for i := 0; i < 2; i++ {
				p := smallPacket("10.77.1.1", "10.77.2.1")
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "deny" {
				l.allow = func(p []byte) bool { return p[28] == 0 }
			}
			m.lastLoss.Store(now.UnixNano())
			r := meshIdleRepair{tail: now}
			defer r.stop()
			r.wake(l, s.seq, now.Add(45*time.Millisecond))
			if mode == "short" {
				if !stream.closed || len(c.frames) != 4 {
					t.Fatal("missing independent fallback")
				}
				return
			}
			want := 2
			if mode == "deny" {
				want = 1
			}
			var w meshSmallWindow
			readMeshRepairs(&stream.buf, func(group [][]byte) {
				got, ok := w.decode(group[0], 1280, nil, m)
				if !ok || len(got) != want || got[0][28] != 0 {
					t.Fatal("unexpected repair")
				}
			})
			if m.gapReliable.Load() != 1 || m.repairSent.Load() != uint64(want) || len(c.frames) != 2 {
				t.Fatal("incorrect repair counters")
			}
		})
	}
}

func TestMeshRelayDeadline(t *testing.T) {
	for limit := meshTransitDelay; limit <= 9*time.Millisecond; limit += time.Microsecond * 250 {
		for elapsed := time.Duration(0); elapsed <= 16*time.Millisecond; elapsed += 50 * time.Microsecond {
			got := meshRelayDeadline(elapsed, limit)
			if got > limit || got < meshTransitDelay || limit-got > time.Millisecond {
				t.Fatal(elapsed, limit, got)
			}
		}
	}
}
