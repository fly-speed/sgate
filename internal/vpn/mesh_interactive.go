package vpn

import (
	"context"
	"encoding/binary"
	"sync"
	"time"
)

// Only the initiator of the authenticated primary can open this data-only
// connection. It never participates in route discovery or protocol election.
type meshInteractive struct {
	replica *meshReplica
	mu      sync.Mutex
	closed  bool
	queue   chan *overlayPacket
	flows   map[meshFlowKey]uint8
}

func (s *meshInteractive) offer(packet *overlayPacket) bool {
	p := packet.data[:packet.n]
	if len(p) < 20 || p[0]>>4 != 4 || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	var key meshFlowKey
	switch p[9] {
	case 1, 17:
		if len(p) > 256 {
			return false
		}
	case 6:
		h := int(p[0]&15) * 4
		if h < 20 || len(p) < h+20 {
			return false
		}
		key = meshTCPKey(p)
		flags := p[h+13]
		budget := s.flows[key]
		// Admit only new connections. Never siphon a download's short tail
		// or retransmissions back out of the bulk stream.
		if flags&2 != 0 {
			if len(s.flows) >= 1024 {
				// Bound stale half-open flows. An eviction returns to the primary.
				for k := range s.flows {
					delete(s.flows, k)
					break
				}
			}
			budget = 12
		}
		if budget == 0 {
			return false
		}
		if len(p) > 768 {
			delete(s.flows, key)
			return false
		}
		if budget == 1 || flags&5 != 0 {
			delete(s.flows, key)
		} else {
			s.flows[key] = budget - 1
		}
	default:
		return false
	}
	packet.copyID = 0
	if s.replica != nil && len(s.queue) < cap(s.queue) {
		s.replica.copyPacket(packet, time.Now())
	}
	select {
	case s.queue <- packet:
		return true
	default:
		if p[9] == 6 {
			delete(s.flows, key)
		}
		return false
	}
}

func (m *meshNetwork) watchInteractive(l *overlayLink, n MeshMember, secondary, bulk bool) {
	retry := time.Second
	for l.ctx.Err() == nil {
		start := time.Now()
		bound := m.dialInteractive(l, n, retry, secondary, bulk)
		if bound && bulk && time.Since(start) >= time.Second {
			// Repair a previously authenticated data lane promptly. Failed
			// handshakes still back off and never disturb the parent.
			retry = 250 * time.Millisecond
		} else if time.Since(start) > time.Minute {
			retry = time.Second
		}
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(retry):
		}
		retry = min(30*time.Second, retry*2)
		// Recover missing lanes independently of the parent session. Limit
		// backoff only while both authenticated bulk channels are missing.
		if bulk && l.preferDirect && l.bulk.Load() == nil && l.spare.Load() == nil {
			retry = min(retry, 2*time.Second)
			if secondary {
				retry += 250 * time.Millisecond
			}
		}
	}
}

func (m *meshNetwork) dialInteractive(l *overlayLink, n MeshMember, retry time.Duration, secondary, bulk bool) bool {
	ctx, cancel := context.WithTimeout(l.ctx, 8*time.Second)
	defer cancel()
	c, err := dialMeshTransport(ctx, n, l.dialEndpoint, m.s.cfg.Mesh.TLS, m.s.cfg.Stats)
	if err != nil {
		return false
	}
	defer c.CloseWithError(0, "interactive finished")
	stop := context.AfterFunc(l.ctx, func() { c.CloseWithError(0, "parent finished") })
	defer stop()
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return false
	}
	st.SetDeadline(time.Now().Add(8 * time.Second))
	cfg := m.s.cfg.Mesh
	h := meshHello{Bulk: bulk, Secondary: secondary, Redundant: l.replica != nil, ID: cfg.ID, Network: m.s.cfg.Network.String(), MTU: m.s.cfg.MTU, Access: true, ReceiverAuth: true, Nonce: meshNonce(), Interactive: true, Parent: l.selectionID}
	var peer meshHello
	// Reuse the bounded primary hello sample. Do not repeatedly probe a
	// uniformly lossy network or delay primary forwarding.
	sample := meshTCPSample(c.connection, time.Now())
	if retry >= 8*time.Second {
		sample = meshSample{}
	}
	if h.Nonce == "" || writeColdHello(st, h, sample) != nil || readJSONLimit(st, &peer, 64<<10) != nil || !peer.Interactive || bulk && !peer.Bulk || peer.ID != n.ID || peer.Network != h.Network || peer.MTU != h.MTU {
		return false
	}
	if !bulk && sample.rtt >= 100*time.Millisecond && meshTCPSample(c.connection, time.Now()).lost > 0 {
		m.logLifecycle("interactive_retry", n.ID, "outbound", "tcp", l, "hello_retransmission", retry.Milliseconds())
		return false
	}
	if cfg.authenticateMesh(c, st, n, h, peer, true) != nil {
		return false
	}
	return m.bindInteractive(c, st, n, l.selectionID, nil, true, secondary, bulk)
}

func (m *meshNetwork) bindInteractive(c *meshConnection, st controlChannel, n MeshMember, parent string, grant *MeshAccessGrant, dial, secondary, bulk bool) bool {
	m.mu.Lock()
	l := m.links[n.ID]
	initiator := n.ID
	if dial {
		initiator = m.s.cfg.Mesh.ID
	}
	valid := l != nil && l.interactiveCapable && l.selectionID == parent && m.initiators[n.ID] == initiator && l.ctx.Err() == nil
	if !dial && valid {
		policy := m.s.cfg.Mesh.accessPolicy()
		valid = policy != nil && grant != nil && l.meshGrant != nil && *grant == *l.meshGrant && policy.grants[n.ID] == *grant
	}
	m.mu.Unlock()
	if !valid {
		return false
	}
	if bulk {
		if !l.bulkCapable || secondary && !l.bulkStandby {
			return false
		}
		return m.bindBulk(l, c, st, n, parent, dial, secondary)
	}
	s := &meshInteractive{queue: make(chan *overlayPacket, 64), flows: make(map[meshFlowKey]uint8)}
	if dial {
		var ack string
		if readJSON(st, &ack) != nil || ack != parent {
			return false
		}
	}
	slot := &l.interactive
	if secondary {
		if l.replica == nil {
			return false
		}
		slot = &l.replica.backup
	} else {
		s.replica = l.replica
	}
	if !slot.CompareAndSwap(nil, s) {
		return false
	}
	defer func() {
		slot.CompareAndSwap(s, nil)
		s.mu.Lock()
		s.closed = true
		close(s.queue)
		s.mu.Unlock()
		for p := range s.queue {
			overlayPackets.Put(p)
			l.stats.drops.Add(1)
		}
	}()
	if !dial && writeJSON(st, parent) != nil {
		return false
	}
	st.SetDeadline(time.Time{})
	event := "interactive_connected"
	if secondary {
		event = "interactive_backup_connected"
	}
	m.logLifecycle(event, n.ID, "", "tcp", l, "authenticated", 0)
	stop := context.AfterFunc(l.ctx, func() { c.CloseWithError(0, "parent closed") })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.CloseWithError(0, "interactive writer stopped")
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		send := func(p []byte) bool {
			st.SetWriteDeadline(time.Now().Add(5 * time.Second))
			err := c.SendDatagram(p)
			st.SetWriteDeadline(time.Time{})
			return err == nil
		}
		for {
			select {
			case <-c.Context().Done():
				return
			case <-l.ctx.Done():
				return
			case <-tick.C:
				if !send([]byte{0}) {
					return
				}
			case item := <-s.queue:
				p := item.data[:item.n]
				ok := l.allow(p)
				wire := p
				if item.copyID != 0 {
					wire = item.data[:item.n+9]
					wire[item.n] = 0xf1
					binary.BigEndian.PutUint64(wire[item.n+1:], item.copyID)
				}
				if ok && !send(wire) {
					overlayPackets.Put(item)
					l.stats.drops.Add(1)
					return
				}
				if !ok {
					l.stats.drops.Add(1)
				} else if (!secondary || item.copyID == 0) && !isPathProbeIP(p) {
					l.stats.overlayTX.Add(uint64(len(p)))
					l.trafficTX.Add(uint64(len(p)))
				}
				overlayPackets.Put(item)
			}
		}
	}()
	for {
		ctx, cancel := context.WithTimeout(l.ctx, 20*time.Second)
		p, err := c.ReceiveDatagram(ctx)
		cancel()
		if err == nil {
			l.sideProgress.Add(1)
		}
		if err == nil && len(p) == 1 && p[0] == 0 {
			continue
		}
		if err != nil || len(p) > 777 || len(p) < 20 || l.ctx.Err() != nil {
			break
		}
		m.mu.Lock()
		current := m.links[n.ID] == l
		m.mu.Unlock()
		if !current {
			break
		}
		if l.replica != nil {
			var ok bool
			p, ok = l.replica.decode(p)
			if !ok {
				continue
			}
		}
		if len(p) > 768 {
			break
		}
		if !isPathProbeIP(p) {
			l.stats.overlayRX.Add(uint64(len(p)))
			l.trafficRX.Add(uint64(len(p)))
		}
		m.s.receiveMeshPacket(n, p, nil, l, true)
	}
	c.CloseWithError(0, "interactive ended")
	<-done
	return true
}
