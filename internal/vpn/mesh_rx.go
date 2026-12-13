package vpn

import "time"

// One reader per dedicated socket. Only defer the next kernel read after a
// sustained burst of large datagrams and evidence of authenticated TCP data.
// Full recvmmsg batches always drain immediately. Back off on fast links.
type meshReadWindow struct {
	last, active, cooldown time.Time
	lastRX                 uint64
	streak, drained        int
}

func (w *meshReadWindow) observe(now time.Time, n, capacity, firstSize int) {
	if n == 0 || firstSize < 1000 || now.Sub(w.last) > 24*time.Millisecond {
		w.streak = 0
	} else {
		w.streak = min(4, w.streak+n)
	}
	w.last = now
	if n == capacity && n > 0 {
		w.drained += n
		if w.drained >= 32 {
			w.cooldown = now.Add(250 * time.Millisecond)
			w.drained = 0
			w.streak = 0
		}
	} else {
		w.drained = 0
	}
}

func (w *meshReadWindow) delay(m *meshQUICMetrics) time.Duration {
	if m == nil || w.streak < 4 || w.drained != 0 || w.last.Before(w.cooldown) {
		return 0
	}
	rx := m.streamRX.Load()
	if rx == nil {
		return 0
	}
	if total := rx.Load(); total-w.lastRX >= 1000 {
		w.lastRX = total
		w.active = w.last
	}
	if rtt := m.rtt.Load(); rtt >= 20000 && w.last.Sub(w.active) < 25*time.Millisecond {
		return min(16*time.Millisecond, time.Duration(rtt)*time.Microsecond*2/5)
	}
	return 0
}
