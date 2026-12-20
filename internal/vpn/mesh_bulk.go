package vpn

import (
	"context"
	"errors"
	"os"
	"time"
)

// Only TCP may use the independently replaceable lane. ACKs, short
// requests and mixed batches keep their original delivery paths.
func meshBulkBatch(ps [][]byte) bool {
	large := false
	for _, p := range ps {
		if len(p) < 20 || p[0]>>4 != 4 || p[9] != 6 {
			return false
		}
		large = large || len(p) > 768
	}
	return large
}

// The caller has authenticated the same initiator, checked the active
// grant and matched the parent selection ID. Never publish a route here.
func (m *meshNetwork) bindBulk(l *overlayLink, c *meshConnection, st controlChannel, n MeshMember, parent string, dial bool) bool {
	r, ok := c.connection.(*recordConnection)
	if !ok || r.packetHandler == nil {
		return false
	}
	if dial {
		var ack string
		if readJSON(st, &ack) != nil || ack != parent {
			return false
		}
	}
	if !l.bulkBound.CompareAndSwap(false, true) {
		return false
	}

	stop := context.AfterFunc(l.ctx, func() { r.finish(context.Canceled) })
	defer stop()
	if !dial && writeJSON(st, parent) != nil {
		l.bulkBound.Store(false)
		return false
	}
	st.SetDeadline(time.Time{})
	// This socket carries neither heartbeats nor short requests. Allow
	// one local WAN queue worth of segments to cross short ACK gaps
	// without spilling a GSO burst back into the inner TCP sender.
	_ = setTCPNotSentLowat(r.raw, 256<<10)
	meshBulkTimeout(r.raw)
	// A one-way outage can also swallow FIN/RST. Do not hold the
	// binding lock for the lifetime of the old socket. Only the current
	// authenticated initiator can replace its own lane.
	old := l.bulk.Swap(r)
	l.bulkBound.Store(false)
	if old != nil {
		old.finish(context.Canceled)
	}
	defer l.bulk.CompareAndSwap(r, nil)
	var host [reliableBatchPackets][]byte
	var batch meshHostBatch
	if r.setPacketHandler(l.ctx, func(ps [][]byte) error {
		m.mu.Lock()
		current := m.links[n.ID] == l
		m.mu.Unlock()
		if !current || l.ctx.Err() != nil || l.bulk.Load() != r {
			return context.Canceled
		}
		var size uint64
		for i, b := range ps {
			if len(b) < 22 || b[0] != 2 || b[1] != 0 || b[2]>>4 != 4 || b[11] != 6 {
				return errors.New("unexpected mesh bulk record")
			}
			ps[i] = b[2:]
			size += uint64(len(ps[i]))
		}
		l.sideProgress.Add(1)
		l.bulkRecent.Store(time.Now().UnixNano())
		l.stats.overlayRX.Add(size)
		l.trafficRX.Add(size)
		m.s.receiveMeshBatch(n, ps, l, host[:0], &batch)
		clear(host[:len(ps)])
		return nil
	}) != nil {
		return false
	}
	m.logLifecycle("bulk_connected", n.ID, "", "tcp", l, "authenticated", 0)
	<-r.Context().Done()
	m.logLifecycle("bulk_disconnected", n.ID, "", "tcp", l, meshErrorClass(r.failure()), 0)
	return true
}

// Extend only a timed out pipe read when an independently authenticated
// socket made progress during this frame. Retry the same read, never restart
// JSON decoding after a partial length prefix or body.
type meshControlGrace struct {
	controlChannel
	link     *overlayLink
	progress uint64
	until    time.Time
}

func (g *meshControlGrace) begin(deadline time.Time) {
	g.progress = g.link.sideProgress.Load()
	g.until = deadline.Add(4 * time.Second)
}
func (g *meshControlGrace) Read(b []byte) (int, error) {
	n, err := g.controlChannel.Read(b)
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || g.link.sideProgress.Load() == g.progress || !time.Now().Before(g.until) {
		return n, err
	}
	until := g.until
	g.until = time.Time{}
	if g.SetReadDeadline(until) != nil {
		return n, err
	}
	return g.controlChannel.Read(b)
}
