package vpn

import (
	"context"
	"encoding/csv"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestMeshSharedLossReplay(t *testing.T) {
	replayMeshPublicLoss(t, "testdata/mesh_c_shared_loss.csv", 97)
}

// Use observed outbound gaps as synthetic timeout events. The heartbeat
// phase, ACK progress and gap feedback are controlled inputs, not inferred
// from encrypted packets.
func TestMeshSharedLossAlarm(t *testing.T) {
	f, err := os.Open("testdata/mesh_c_shared_loss.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"baseline", "clears", "tail", "mild-tail", "continues", "blackhole", "no-relay", "healthy", "reorder", "backlog", "pto", "third"} {
		t.Run(mode, func(t *testing.T) {
			link := func() *overlayLink {
				return &overlayLink{ctx: context.Background(), routing: true, multiHop: true, meshQUIC: new(meshQUICMetrics)}
			}
			b, d := link(), link()
			m := &meshNetwork{s: &Server{cfg: Config{Mesh: &MeshConfig{ID: "C", Members: []MeshMember{{ID: "B", Relay: mode != "no-relay"}}}}}, links: map[string]*overlayLink{"B": b, "D": d}}
			if mode == "third" {
				m.links["E"] = link()
			}
			q := &d.quality
			x := d.meshQUIC
			now := time.UnixMicro(397400000)
			q.stall.last = now
			for i := 0; i < 2; i++ {
				end := now.Add(time.Second)
				for _, row := range rows[1:] {
					us, e := strconv.ParseInt(row[0], 10, 64)
					if e != nil {
						t.Fatal(e)
					}
					if us < now.UnixMicro() || us >= end.UnixMicro() {
						continue
					}
					v := m.links[row[1]].meshQUIC
					if v != x && mode == "healthy" {
						continue
					}
					if v != x && mode == "reorder" {
						v.reorderLoss.Add(1)
						continue
					}
					v.timeLoss.Add(1)
					v.priorTimeLossAt.Store(v.timeLossAt.Swap(us * 1000))
				}
				x.acked.Add(60)
				x.smallFrames.Add(60)
				x.gapRetries.Add(6)
				if mode == "backlog" {
					d.backlogAlarm.Store(true)
				}
				if mode == "pto" {
					x.consecutivePTO.Store(1)
				}
				now = end
				if mode == "baseline" {
					q.sampleStall(now, x)
				} else {
					q.sampleLinkStall(now, x, m, d)
				}
			}
			clears := mode == "clears" || mode == "tail" || mode == "mild-tail"
			hold := clears || mode == "continues" || mode == "blackhole"
			if q.outgoing.Degraded == hold || q.stall.sharedPending != hold {
				t.Fatal("alarm", q.outgoing, q.stall.sharedPending)
			}
			if !hold {
				return
			}
			if mode != "blackhole" {
				x.acked.Add(60)
			}
			if mode == "tail" {
				x.timeLoss.Add(3)
				x.gapRetries.Add(4)
				x.smallFrames.Add(60)
			}
			if mode == "mild-tail" {
				x.timeLoss.Add(1)
				x.pto.Add(2)
				x.smallFrames.Add(60)
			}
			if mode == "continues" {
				x.timeLoss.Add(12)
				x.gapRetries.Add(5)
				x.smallFrames.Add(50)
			}
			q.sampleLinkStall(now.Add(time.Second), x, m, d)
			if q.stall.sharedPending || q.outgoing.Degraded == clears || x.alarmDeferred.Load() != 1 || x.snapshot().AlarmShared != 1 {
				t.Fatal("confirmation", q.outgoing)
			}
		})
	}
}
