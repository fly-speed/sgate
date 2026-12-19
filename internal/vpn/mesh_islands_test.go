package vpn

import (
	"testing"
	"time"
)

func TestMeshSparseFeedbackPressure(t *testing.T) {
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	c := new(smallCapture)
	l := &overlayLink{meshQUIC: m, history: h, conn: c}
	now := time.Unix(500, 0)
	var s meshSmallSender
	for i := 1; i <= 40; i++ {
		p := smallPacket("10.77.1.1", "10.77.2.1")
		p[28] = byte(i)
		if _, err := s.send(l, [][]byte{p}, now); err != nil {
			t.Fatal(err)
		}
	}
	h.pending = meshGap{1, 2}
	h.expires = now.Add(time.Second)
	for i := uint64(5); i <= 36; i++ {
		if i == 18 {
			continue
		}
		enqueueMeshTestGap(h, i, i)
		if i == 16 || i == 29 {
			h.retry(l, now.Add(time.Duration(i)*time.Millisecond))
		}
	}
	if len(c.frames) != 40 {
		t.Fatal("closed window")
	}
	m.cwnd.Store(64000)
	for turn := 0; turn < 45; turn++ {
		h.retry(l, now.Add(50*time.Millisecond+time.Duration(turn)*6*time.Millisecond))
	}
	var w meshSmallWindow
	var got []byte
	for _, b := range c.frames[40:] {
		packets, _ := w.decode(b, 1280, nil, m)
		for _, p := range packets {
			got = append(got, p[28])
		}
	}
	t.Logf("delivered=%d merged=%d full=%d", len(got), m.gapMerged.Load(), m.gapFull.Load())
	for i := byte(1); i <= 36; i++ {
		if i == 3 || i == 4 || i == 18 {
			continue
		}
		if len(got) == 0 || got[0] != i {
			t.Fatalf("expected %d, remaining %v", i, got)
		}
		got = got[1:]
	}
	if len(got) > 0 || m.gapFull.Load() != 0 {
		t.Fatal("duplicate or saturated")
	}
}

func TestMeshSaturatedHeartbeat(t *testing.T) {
	for _, skip := range []string{"", "feedback", "full", "loss", "busy", "inactive", "stale"} {
		t.Run("without-"+skip, func(t *testing.T) {
			m := new(meshQUICMetrics)
			var q meshQuality
			now := time.Unix(500, 0)
			q.sampleStall(now, m)
			m.acked.Store(48)
			if skip != "inactive" {
				m.smallFrames.Store(54)
			}
			if skip != "feedback" {
				m.gapReceived.Store(18)
			}
			if skip != "busy" {
				m.gapBlocked.Store(34)
			}
			if skip != "full" {
				m.gapFull.Store(7)
			}
			if skip != "loss" {
				m.timeLoss.Store(14)
			}
			if skip == "stale" {
				now = now.Add(5 * time.Second)
			}
			if q.sampleStall(now.Add(time.Second), m) != (skip == "") {
				t.Fatal("unexpected degradation")
			}
		})
	}
}
