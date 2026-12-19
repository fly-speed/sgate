package vpn

import (
	"errors"
	"os"
	"time"
)

// Preserve a partially read length or JSON body across one control-stream
// timeout. Never restart the frame. Only a recent loss followed by fresh
// authenticated transport ACKs permits an extra heartbeat on a fast hop.
type meshControlRead struct {
	stream   controlChannel
	metrics  *meshQUICMetrics
	deadline time.Time
}

func (r *meshControlRead) Read(p []byte) (int, error) {
	n, err := r.stream.Read(p)
	if err == nil || r.deadline.IsZero() || !errors.Is(err, os.ErrDeadlineExceeded) {
		return n, err
	}
	now := time.Now()
	m := r.metrics
	loss := m.lastLoss.Load()
	age := now.UnixNano() - loss
	end := r.deadline.Add(time.Second)
	if loss == 0 || age < 0 || age >= int64(time.Second) || !now.Before(end) || m.consecutivePTO.Load() != 0 ||
		m.acked.Load() <= m.lossACKs.Load() || m.lastLoss.Load() != loss || r.stream.SetReadDeadline(end) != nil {
		return n, err
	}
	r.deadline = time.Time{}
	if n > 0 {
		return n, nil
	}
	return r.stream.Read(p)
}
