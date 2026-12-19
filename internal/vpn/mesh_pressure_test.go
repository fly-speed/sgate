package vpn

import (
	"testing"
	"time"
)

// Synthetic heartbeats: ACKs keep flowing, loss stays below the existing
// 8-packet burst threshold, but the receiver continues to request repair.
func TestMeshRepairPressure(t *testing.T) {
	for _, mode := range []string{"sustained", "full", "single", "reordered", "no-expiry", "stream-expiry", "idle", "reset", "stale", "gapped", "no-requests", "no-blocks"} {
		t.Run(mode, func(t *testing.T) {
			var q meshQuality
			m := new(meshQUICMetrics)
			now := time.Unix(500, 0)
			q.sampleStall(now, m)
			want := mode == "sustained" || mode == "full" || mode == "gapped"
			changed := 0
			for i := 1; i <= 5; i++ {
				now = now.Add(time.Second)
				if mode == "stale" && i == 2 {
					now = now.Add(5 * time.Second)
				}
				m.acked.Add(60)
				if mode != "idle" {
					m.smallFrames.Add(60)
				}
				if i == 1 || i == 2 && mode != "single" && mode != "gapped" || i == 3 && mode == "gapped" {
					if mode != "no-blocks" {
						m.gapBlocked.Add(17)
					}
					if mode != "no-requests" {
						m.gapReceived.Add(2)
					}
					if mode != "reordered" {
						m.timeLoss.Add(1)
					}
					if i == 1 {
						if mode == "full" {
							m.gapFull.Add(1)
						} else if mode != "no-expiry" {
							(&meshHistoryFrame{seq: 1, streamed: mode == "stream-expiry"}).expire(m, 1)
						}
					}
					if i == 2 && mode == "reset" {
						m.gapBlocked.Store(0)
					}
				}
				if q.sampleStall(now, m) {
					changed++
					t.Logf("alarm at heartbeat %d", i)
					if i < 2 {
						t.Fatal("single heartbeat")
					}
				}
			}
			if q.outgoing.Degraded != want || changed != map[bool]int{true: 1}[want] {
				t.Fatal("alarm mismatch", changed, want)
			}
			if want {
				for i := 0; i < 16; i++ {
					now = now.Add(time.Second)
					m.acked.Add(60)
					if q.sampleStall(now, m) {
						changed++
					}
				}
				if changed != 2 || q.outgoing.Degraded {
					t.Fatal("not recovered exactly once")
				}
			}
		})
	}
}

func TestMeshRepairCreditRace(t *testing.T) {
	var r meshIdleRepair
	defer r.stop()
	m := new(meshQUICMetrics)
	m.cwnd.Store(6400)
	r.waitCredit(m)
	<-r.creditSignal()
	m.inflight.Store(6300)
	if r.takeCredit() {
		t.Fatal("consumed stale credit")
	}
	m.inflight.Store(0)
	m.signalRepairCredit()
	select {
	case <-r.creditSignal():
		if !r.takeCredit() {
			t.Fatal("missed new credit")
		}
	default:
		t.Fatal("not subscribed")
	}
	r.clearCredit()
	if r.creditSignal() != nil {
		t.Fatal("idle subscription")
	}
}
