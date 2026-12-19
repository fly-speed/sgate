package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func enqueueMeshTestGap(h *meshHistory, first, last uint64) {
	var b [17]byte
	b[0] = meshGapType
	binary.BigEndian.PutUint64(b[1:], first)
	binary.BigEndian.PutUint64(b[9:], last)
	h.request(b[:])
}

func TestMeshPendingCoverage(t *testing.T) {
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	for i := uint64(1); i < 100; i++ {
		enqueueMeshTestGap(h, i, i+31)
		enqueueMeshTestGap(h, i+32, i+63)
		enqueueMeshTestGap(h, i, i+63)
		enqueueMeshTestGap(h, i+16, i+48)
		enqueueMeshTestGap(h, i+1, i+64)
		if len(h.requests) != 3 {
			t.Fatal(i, len(h.requests))
		}
		<-h.requests
		enqueueMeshTestGap(h, i, i)
		for _, g := range []meshGap{{i + 32, i + 63}, {i + 1, i + 64}, {i, i}} {
			if got := <-h.requests; got != g {
				t.Fatal(i, g, got)
			}
		}
	}
	if m.snapshot().GapMerged != 198 {
		t.Fatal("wrong coverage")
	}
}

func TestMeshGapClosedWindowReplay(t *testing.T) {
	for _, merge := range []bool{false, true} {
		m := new(meshQUICMetrics)
		h := newMeshHistory(m)
		if !merge {
			h.metrics = nil
		}
		now := time.Unix(500, 0)
		c := new(smallCapture)
		l := &overlayLink{meshQUIC: m, conn: c, history: h}
		var sender meshSmallSender
		p := smallPacket("10.77.3.1", "10.77.4.1")
		for i := 0; i < 32; i++ {
			p[28] = byte(i)
			if _, err := sender.send(l, [][]byte{p}, now); err != nil {
				t.Fatal(err)
			}
		}
		for i := uint64(1); i <= 16; i++ {
			for n := 0; n < 3; n++ {
				enqueueMeshTestGap(h, 2*i, 2*i)
			}
		}
		if !merge {
			h.metrics = m
		}
		rejected := 48 - len(h.requests) - int(m.gapMerged.Load())
		var idle meshIdleRepair
		h.pending = <-h.requests
		h.expires = now.Add(time.Second)
		idle.wake(l, sender.seq, now)
		if len(c.frames) != 32 || idle.waiting == nil {
			t.Fatal("sent with no room")
		}
		m.cwnd.Store(65536)
		m.signalRepairCredit()
		m.signalRepairCredit()
		if len(idle.credit) != 1 {
			t.Fatal("expected one wake")
		}
		<-idle.credit
		idle.stop()
		for i := 0; i < 20; i++ {
			h.retry(l, now.Add(time.Duration(i+1)*6*time.Millisecond))
		}
		seen := map[uint64]bool{}
		for _, f := range c.frames[32:] {
			seen[binary.BigEndian.Uint64(f[2:])] = true
		}
		t.Logf("merge=%t distinct=%d merged=%d full=%d", merge, len(seen), m.gapMerged.Load(), rejected)
		if merge && (len(seen) != 16 || m.gapFull.Load() != 0 || m.gapMerged.Load() != 32) || !merge && len(seen) != 6 {
			t.Fatal("unexpected coverage")
		}
	}
}

func TestMeshCreditSubscribeRace(t *testing.T) {
	m := new(meshQUICMetrics)
	var r meshIdleRepair
	for i := 0; i < 200; i++ {
		m.cwnd.Store(0)
		done := make(chan struct{})
		go func() { m.cwnd.Store(65536); m.signalRepairCredit(); close(done) }()
		r.waitCredit(m)
		<-done
		if len(r.credit) != 1 || m.credit.Load() != nil {
			t.Fatal("missed update")
		}
		<-r.credit
		r.stop()
	}
}
