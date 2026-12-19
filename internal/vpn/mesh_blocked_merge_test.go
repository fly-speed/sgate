package vpn

import (
	"testing"
	"time"
)

// Multiple receiver passes report progressively larger ranges while
// credit is exhausted. No retry is allowed until the window reopens.
func TestMeshBlockedOverlap(t *testing.T) {
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	c := new(smallCapture)
	l := &overlayLink{meshQUIC: m, history: h, conn: c}
	now := time.Unix(10, 0)
	var s meshSmallSender
	for i := 0; i < 32; i++ {
		p := smallPacket("10.77.3.1", "10.77.4.1")
		if _, err := s.send(l, [][]byte{p}, now); err != nil {
			t.Fatal(err)
		}
	}
	h.pending = meshGap{1, 2}
	h.expires = now.Add(time.Second)
	for i := uint64(3); i <= 32; i++ {
		enqueueMeshTestGap(h, 1, i)
		if i%8 == 0 {
			h.retry(l, now.Add(time.Duration(i)*time.Millisecond))
		}
	}
	if len(c.frames) != 32 || !h.expires.Equal(now.Add(time.Second)) {
		t.Fatal("credit or deadline bypass")
	}
	m.cwnd.Store(64000)
	for turn := 0; turn < 12; turn++ {
		h.retry(l, now.Add(50*time.Millisecond+time.Duration(turn)*6*time.Millisecond))
	}
	var w meshSmallWindow
	n := 0
	for _, b := range c.frames[32:] {
		p, _ := w.decode(b, 1280, nil, m)
		n += len(p)
	}
	t.Logf("delivered=%d full=%d merged=%d", n, m.gapFull.Load(), m.gapMerged.Load())
	if n != 32 || m.gapFull.Load() != 0 {
		t.Fatal("lost recovery work")
	}
}

func TestMeshBlockedFence(t *testing.T) {
	now := time.Now()
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	h.pending = meshGap{1, 3}
	h.expires = now.Add(time.Second)
	for _, g := range []meshGap{{2, 4}, {5, 5}, {7, 8}, {9, 11}} {
		enqueueMeshTestGap(h, g.first, g.last)
	}
	h.foldBlocked(now)
	if h.pending != (meshGap{1, 5}) || h.deferredGap != (meshGap{7, 8}) {
		t.Fatal("crossed hole", h.pending, h.deferredGap)
	}
	h.pending.first = 6
	var r meshIdleRepair
	defer r.stop()
	if r.next(h) != nil || h.pending != (meshGap{7, 8}) || r.waiting != m {
		t.Fatal("pending order or missing credit wake")
	}
	m.cwnd.Store(8192)
	m.signalRepairCredit()
	select {
	case <-r.credit:
	default:
		t.Fatal("lost initial credit")
	}
	if g := <-h.requests; g != (meshGap{9, 11}) {
		t.Fatal(g)
	}
	for _, tc := range []meshGap{{5, 66}, {1, 7}, {10, 11}} {
		h.pending = meshGap{2, 4}
		h.expires = now.Add(time.Second)
		h.requests <- tc
		for i := 0; i < 3; i++ {
			h.requests <- meshGap{8, 9}
		}
		h.foldBlocked(now)
		if h.pending != (meshGap{2, 4}) || h.deferredGap != tc {
			t.Fatal(tc)
		}
		h.deferredGap = meshGap{}
		for len(h.requests) > 0 {
			<-h.requests
		}
	}
}
