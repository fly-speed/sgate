package vpn

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// One QUIC connection and congestion controller, independent ordered streams.
// Pin on SYN (including SYN-ACK), never switch lanes based on packet size.
const meshLaneCount = 4
const meshMaxPins = 8192

type meshPin struct {
	lane int
	seen time.Time
}

type meshLanes struct {
	mu      sync.Mutex
	streams [meshLaneCount]*meshTCPStream
	pins    map[meshFlowKey]meshPin
	busy    [meshLaneCount]time.Time
	cursor  int
	sweep   time.Time
	queued  atomic.Int32
}

func (p *meshTCPStream) streams() []*meshTCPStream {
	if p == nil {
		return nil
	}
	if p.lanes == nil {
		return []*meshTCPStream{p}
	}
	return p.lanes.streams[:]
}

func (p *meshTCPStream) selectLane(b []byte, reverse bool) *meshTCPStream {
	if p.lanes == nil || len(b) < 40 || b[0]>>4 != 4 || b[9] != 6 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
		return p
	}
	h := int(b[0]&15) * 4
	if h < 20 || h+20 > len(b) {
		return p
	}
	k := meshTCPKey(b)
	if reverse {
		k = meshFlowKey{k[4], k[5], k[6], k[7], k[0], k[1], k[2], k[3], k[10], k[11], k[8], k[9]}
	}
	m := p.lanes
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	pin, found := m.pins[k]
	if !found && b[h+13]&2 != 0 {
		if now.After(m.sweep) {
			for key, v := range m.pins {
				if now.Sub(v.seen) > 2*time.Minute {
					delete(m.pins, key)
				}
			}
			m.sweep = now.Add(30 * time.Second)
		}
		if len(m.pins) < meshMaxPins {
			// Prefer an idle lane. Spread simultaneous openers before any data arrives.
			pin.lane = m.cursor
			for i := 0; i < meshLaneCount; i++ {
				j := (m.cursor + i) % meshLaneCount
				if now.Sub(m.busy[j]) > time.Second {
					pin.lane = j
					break
				}
				if m.busy[j].Before(m.busy[pin.lane]) {
					pin.lane = j
				}
			}
			m.cursor = (pin.lane + 1) % meshLaneCount
			found = true
		}
	}
	if found && now.Sub(pin.seen) > time.Second {
		pin.seen = now
		m.pins[k] = pin
	}
	if !reverse && len(b) > 512 {
		m.busy[pin.lane] = now
	}
	return m.streams[pin.lane]
}
