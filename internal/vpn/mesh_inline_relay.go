package vpn

import (
	"encoding/binary"
	"time"
)

// tryMeshHost returns the accepted prefix without waiting for readiness.
type meshHostWriter interface{ tryMeshHost([][]byte) int }

// Called under receiveMu with the normal reader asleep. Cached bindings
// must still belong to the same authorized session and routing snapshot.
func (l *overlayLink) tryTransit(b []byte, mtu int, w *meshSmallWindow) bool {
	if len(b) < meshSmallHeader+28 || len(b) > meshSmallMax || (!l.pathBatch && len(b) > meshSmallWide) || b[0] != meshSmallType || b[1] != 0 {
		return false
	}
	if w.count != 0 || w.finalCount != 0 || w.witnessed > w.high || w.high == 0 || w.high == ^uint64(0) || w.checked > w.high || w.high-w.checked > 2 || !w.contiguousAfterCheck() {
		return false
	}
	seq := binary.BigEndian.Uint64(b[2:])
	if seq == 0 || seq != w.high+1 {
		return false
	}
	body := b[meshSmallHeader:]
	// Validate the entire frame before committing a prefix. Host packets
	// and packets for a single next hop keep their respective wire order.
	if w.seen[seq%256] == seq || len(l.inlineSuffix) > 0 {
		return false
	}
	// Keep offsets into the already validated frame instead of a second
	// stack array of slice headers. No borrowed pointer survives the call.
	var relay [reliableBatchPackets]uint16
	var next *overlayLink
	var pair, prior uint64
	var priorDest *overlayLink
	var havePrior bool
	var dest *overlayLink
	local := l.inlinePackets[:0]
	defer func() { clear(local) }()
	transit := relay[:0]
	for len(body) > 0 {
		if len(body) < 28 || len(local)+len(transit) >= reliableBatchPackets {
			return false
		}
		size := int(binary.BigEndian.Uint16(body[2:]))
		if size < 28 || size > mtu || size > len(body) || size == diagnosticSize {
			return false
		}
		p := body[:size:size]
		if !meshSmallUDP(p) {
			return false
		}
		if key := meshHostPair(p); key != pair || len(local)+len(transit) == 0 {
			// Local and transit packets often alternate. Reuse both
			// bindings within this frame only, under the same receive lock.
			if havePrior && key == prior {
				pair, prior = prior, pair
				dest, priorDest = priorDest, dest
			} else {
				prior, priorDest, havePrior = pair, dest, len(local)+len(transit) > 0
				var ok bool
				dest, ok = l.transitCache.lookupFrom(l.meshServer, key, l, l.inlineRelayID)
				if !ok {
					return false
				}
				pair = key
			}
		}
		if dest == nil {
			if l.inlineHost == nil {
				return false
			}
			local = append(local, p)
		} else {
			if p[8] <= 1 || dest == l || !dest.smallBatch || !dest.routing || dest.meshNext == l.meshNext || next != nil && next != dest {
				return false
			}
			next = dest
			transit = append(transit, uint16(len(b)-len(body)))
		}
		body = body[size:]
	}
	if next != nil && len(next.queue)+len(transit) >= cap(next.queue) {
		return false
	}
	if len(local) > 0 {
		if !l.meshServer.writeMu.TryLock() {
			return false
		}
		written := l.inlineHost.tryMeshHost(local)
		l.meshServer.writeMu.Unlock()
		if written == 0 {
			return false
		}
		l.meshQUIC.inlineHost.Add(1)
		if written < len(local) {
			// Keep only the unwritten suffix. The original frame wakes the
			// regular reader but its committed sequence cannot be accepted twice.
			// The QUIC packet is borrowed only until the callback returns.
			l.inlineSuffix = make([][]byte, len(local)-written)
			for i, ip := range local[written:] {
				l.inlineSuffix[i] = append([]byte(nil), ip...)
			}
		}
	}
	// The fast path proved continuity, no outstanding checks and a fresh
	// next sequence before delivery. Match feedbackAt's two-frame horizon
	// without scanning the same receive window again.
	w.high = seq
	w.seen[seq%256] = seq
	w.checked = max(w.checked, seq-2)
	now := time.Now()
	for _, p := range local {
		l.schedule.received(p, now)
	}
	burst := meshRelayBurst{at: now}
	// Only local replies consult the reverse-flow hint. Recording a
	// forwarded flow here can evict a local interaction on a hash collision.
	// Transit priority is carried by the original DSCP bits.
	for _, offset := range transit {
		p := b[offset:]
		n := int(binary.BigEndian.Uint16(p[2:]))
		p = p[:n:n]
		if !next.enqueuePacket(p, true, nil, 0, l.meshNext, true, l, &burst) {
			l.stats.drops.Add(1)
		}
	}
	if burst.queued {
		next.notifyQueue(burst.urgent, true, true)
	}
	size := uint64(len(b) - meshSmallHeader)
	l.stats.overlayRX.Add(size)
	l.trafficRX.Add(size)
	if next != nil {
		l.meshQUIC.inlineRelay.Add(1)
	}
	return len(l.inlineSuffix) == 0
}
