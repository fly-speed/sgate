package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshRepair(t *testing.T) {
	m := new(meshQUICMetrics)
	m.cwnd.Store(2880)
	var s meshRepairSender
	defer s.stop()
	now := time.Now()
	p := make([]byte, 84)
	p[0], p[9] = 0x45, 17
	plain := func() {
		t.Helper()
		if s.protect(p, 5, m, now) != 5 {
			t.Fatal("unexpected protection")
		}
	}
	plain()
	m.lastLoss.Store(now.UnixNano())
	m.inflight.Store(2000)
	plain()
	m.inflight.Store(0)
	p[9] = 6
	plain()
	p[9] = 1
	p[6] = 32
	plain()
	p[6] = 0
	id := s.protect(p, 5, m, now)
	if id != repairFlag|1 {
		t.Fatal(id)
	}
	plain()
	var w meshRepairWindow
	err := fragmentsBuffer(p, id, func(frame []byte) error {
		s.remember(frame)
		if w.duplicate(s.frame[:s.n], m) || !w.duplicate(frame, m) {
			t.Fatal("copy delivered twice")
		}
		binary.BigEndian.PutUint64(frame[2:], repairFlag|2)
		if w.duplicate(frame, m) {
			t.Fatal("fresh packet")
		}
		binary.BigEndian.PutUint64(frame[2:], repairFlag|repairCopy|2)
		if !w.duplicate(frame, m) {
			t.Fatal("late copy")
		}
		for _, seq := range []uint64{300, 299, 301} {
			binary.BigEndian.PutUint64(frame[2:], repairFlag|seq)
			if w.duplicate(frame, m) {
				t.Fatal("reordering")
			}
		}
		if !w.duplicate(s.frame[:s.n], m) {
			t.Fatal("expired copy")
		}
		return nil
	}, nil)
	if err != nil || m.repairFirst.Load() != 1 || m.repairLateOriginal.Load() != 1 {
		t.Fatal(err)
	}
	<-s.tick
	s.tick = nil
	plain()
	now = now.Add(13 * time.Second)
	plain()
}
