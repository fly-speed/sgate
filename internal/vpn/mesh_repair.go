package vpn

import (
	"encoding/binary"
	"time"
)

// A separate sequence space keeps duplicate suppression independent of bulk traffic.
const (
	repairFlag  uint64 = 1 << 63
	repairCopy  uint64 = 1 << 62
	repairLimit        = 256
)

type meshRepairSender struct {
	timer *time.Timer
	tick  <-chan time.Time
	seq   uint64
	last  time.Time
	frame [headerSize + repairLimit]byte
	n     int
}

func (s *meshRepairSender) stop() {
	if s.timer != nil {
		s.timer.Stop()
	}
}

func repairRoom(m *meshQUICMetrics) bool {
	return m.inflight.Load()+1200 < m.cwnd.Load()
}

// Called only by the link writer. One pending copy, no backlog or catch-up.
func (s *meshRepairSender) protect(p []byte, id uint64, m *meshQUICMetrics, now time.Time) uint64 {
	if s.tick != nil || len(p) < 20 || len(p) > repairLimit || p[0]>>4 != 4 || (p[9] != 1 && p[9] != 17) || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
		return id
	}
	age := now.UnixNano() - m.lastLoss.Load()
	if age < 0 || age > int64(12*time.Second) || now.Sub(s.last) < 40*time.Millisecond || !repairRoom(m) {
		return id
	}
	s.seq++
	s.last = now
	if s.timer == nil {
		s.timer = time.NewTimer(16 * time.Millisecond)
	} else {
		s.timer.Reset(16 * time.Millisecond)
	}
	s.tick = s.timer.C
	return repairFlag | s.seq
}

func (s *meshRepairSender) remember(frame []byte) {
	s.n = copy(s.frame[:], frame)
	binary.BigEndian.PutUint64(s.frame[2:], repairFlag|repairCopy|s.seq)
}

type meshRepairWindow struct {
	high uint64
	seen [256]uint64
}

// Called under receiveMu after frame validation, before traffic accounting.
func (w *meshRepairWindow) duplicate(frame []byte, m *meshQUICMetrics) bool {
	if len(frame) < headerSize || frame[0] != 1 || frame[13] != 1 || frame[2]&0x80 == 0 {
		return false
	}
	id := binary.BigEndian.Uint64(frame[2:])
	seq := id &^ (repairFlag | repairCopy)
	slot := &w.seen[seq%uint64(len(w.seen))]
	if seq+uint64(len(w.seen)) <= w.high || *slot == seq {
		m.repairDuplicates.Add(1)
		if *slot == seq && id&repairCopy == 0 {
			m.repairLateOriginal.Add(1)
		}
		return true
	}
	*slot = seq
	w.high = max(w.high, seq)
	if id&repairCopy != 0 {
		m.repairFirst.Add(1)
	}
	return false
}
