package vpn

import "time"

// One reader per dedicated socket. Only defer the next kernel read after a
// sustained burst of large datagrams and evidence of authenticated TCP data.
// Full recvmmsg batches always drain immediately. Back off on fast links.
type meshReadWindow struct {
	last, active, cooldown, interactive time.Time
	lastRX                              uint64
	streak, drained, lastBatch          int
	bulk                                int
	small                               bool
}

func (w *meshReadWindow) observe(now time.Time, n, capacity, maxSize int) {
	w.lastBatch = n
	// A transport ACK between data bursts must be read promptly, but
	// need not force the next burst to start warming up from scratch.
	if n > 0 && n < capacity && maxSize < 1000 && !w.small && w.bulk >= 2 && now.Sub(w.last) <= 28*time.Millisecond {
		w.small = true
		w.drained = 0
		return
	}
	w.small = false
	if n == 0 || maxSize < 1000 || now.Sub(w.last) > 28*time.Millisecond {
		w.streak = 0
	} else {
		w.streak = min(4, w.streak+n)
	}
	// A full kernel batch is drained immediately. On lower-rate links
	// allow a little more time to collect the next partial batch, only
	// after sustained stream activity. Don't add delay on tiny reads.
	if n == 0 || maxSize < 1000 || now.Sub(w.last) > 28*time.Millisecond || n == capacity {
		w.bulk = 0
	} else if n >= 2 && n <= 6 {
		w.bulk = min(2, w.bulk+1)
	}
	w.last = now
	if n == capacity && n > 0 {
		w.drained += n
		if w.drained >= max(32, 3*capacity) {
			w.cooldown = now.Add(250 * time.Millisecond)
			w.drained = 0
			w.streak = 0
		}
	} else {
		w.drained = 0
	}
}

func (w *meshReadWindow) delay(m *meshQUICMetrics) time.Duration {
	if m == nil {
		return 0
	}
	// Bound coalescing while waiting for a short reply. Use the
	// reader's monotonic clock, with no additional wakeup timer.
	if m.localSYN.Load() && m.localSYN.Swap(false) {
		rtt := m.rtt.Load()
		w.interactive = w.last.Add(min(160*time.Millisecond, 3*time.Duration(rtt)*time.Microsecond))
	}

	if w.small || w.streak < 4 || w.drained != 0 || w.last.Before(w.cooldown) {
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
		if w.last.Before(w.interactive) {
			return min(14*time.Millisecond, time.Duration(rtt)*time.Microsecond*2/5)
		}
		// At high rates avoid filling the kernel batch and repeatedly
		// entering fast-link cooldown. Always drain full batches first.
		if w.lastBatch >= 24 {
			return min(15*time.Millisecond, time.Duration(rtt)*time.Microsecond*2/5)
		}
		if w.lastBatch >= 10 {
			return min(21*time.Millisecond, time.Duration(rtt)*time.Microsecond/2)
		}
		if w.bulk >= 2 {
			return min(23*time.Millisecond, time.Duration(rtt)*time.Microsecond/2)
		}
		return min(16*time.Millisecond, time.Duration(rtt)*time.Microsecond*2/5)
	}
	return 0
}
