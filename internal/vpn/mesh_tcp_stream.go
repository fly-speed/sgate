package vpn

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// TCP IP packets need retransmission: dropping them at either the bounded
// application queue or QUIC DATAGRAM queue collapses the inner TCP window.
// Use a separately negotiated stream; control, probes, UDP and ICMP remain
// independent. Older peers continue to use the original datagram protocol.
func meshQUICConfig() *quic.Config {
	c := quicConfig()
	c.UseCubicCongestionControl = true
	c.CoalesceDatagrams = true
	c.PacketReorderingThreshold = 20
	c.Tracer = meshQUICTracerProfile(c.UseCubicCongestionControl, c.PacketReorderingThreshold)
	c.MaxIncomingStreams = 1 + meshLaneCount
	c.InitialStreamReceiveWindow = 256 << 10
	c.MaxStreamReceiveWindow = 8 << 20
	c.InitialConnectionReceiveWindow = 512 << 10
	c.MaxConnectionReceiveWindow = 16 << 20
	return c
}

const meshTCPQueueSize = 4096
const meshTCPDatagramQueueSize = 512
const meshTCPPreface = "sgate-mesh-tcp-v1\n"

type meshTCPStream struct {
	lanes               *meshLanes
	stream              controlChannel
	largeBatch          bool // sender-owned, read in queue.take
	queue               *meshTCPQueue
	drops, peak, tx, rx atomic.Uint64
	acksCoalesced       atomic.Uint64
	ceMarks             atomic.Uint64
}

func openMeshTCPStream(ctx context.Context, c connection, dial, split bool) (*meshTCPStream, error) {
	// Only authenticated QUIC mesh connections may negotiate this capability.
	if _, ok := c.(quicConnection); !ok {
		return nil, errors.New("TCP stream requires QUIC")
	}
	auth, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if !split {
		return openMeshLane(auth, c, dial)
	}
	m := &meshLanes{pins: make(map[meshFlowKey]meshPin)}
	for i := range m.streams {
		lane, err := openMeshLane(auth, c, dial)
		if err != nil {
			return nil, err
		}
		lane.lanes = m
		lane.queue.shared = &m.queued
		m.streams[i] = lane
	}
	return m.streams[0], nil
}

func openMeshLane(auth context.Context, c connection, dial bool) (*meshTCPStream, error) {
	var stream controlChannel
	var err error
	if dial {
		stream, err = c.OpenStreamSync(auth)
	} else {
		stream, err = c.AcceptStream(auth)
	}
	if err != nil {
		return nil, err
	}
	deadline, _ := auth.Deadline()
	stream.SetDeadline(deadline)
	exchange := func() error {
		b := make([]byte, len(meshTCPPreface))
		if dial {
			if _, err := io.WriteString(stream, meshTCPPreface); err != nil {
				return err
			}
		}
		if _, err := io.ReadFull(stream, b); err != nil {
			return err
		}
		if string(b) != meshTCPPreface {
			return errors.New("invalid mesh TCP preface")
		}
		if !dial {
			_, err := io.WriteString(stream, meshTCPPreface)
			return err
		}
		return nil
	}
	if err := exchange(); err != nil {
		return nil, err
	}
	stream.SetDeadline(time.Time{})
	return &meshTCPStream{stream: stream, queue: newMeshTCPQueue()}, nil
}

func (p *meshTCPStream) enqueue(l *overlayLink, packet *overlayPacket) {

	// Never block the shared TUN reader or a relay's receive loop. Queues have
	// fixed memory bounds, and excess load is visible in per-neighbor counters.
	lane := p.selectLane(packet.data[:packet.n], false)
	if n := lane.queue.push(packet); n > 0 {
		storeMax(&p.peak, uint64(n))
	} else {
		overlayPackets.Put(packet)
		p.drops.Add(1)
		l.stats.drops.Add(1)
	}
}

// Shorten the next scheduling round when a bulk write blocks. A short
// request cannot overtake data already handed to the reliable QUIC stream.
// Use hysteresis and return to full batches when the queue drains.
func meshWriteBatch(limit, n int, elapsed time.Duration) int {
	if n < limit {
		return 24
	}
	if elapsed > 30*time.Millisecond {
		return max(6, limit/2)
	}
	if elapsed < 6*time.Millisecond {
		return min(24, limit*2)
	}
	return limit
}

func (p *meshTCPStream) send(l *overlayLink, mtu int) error {
	// Bound the bytes already committed to a blocking QUIC write.
	var owned [24]*overlayPacket
	limit := len(owned)
	var workspace [24 * (1500 + 2)]byte
	for {
		if err := l.ctx.Err(); err != nil {
			return err
		}
		p.largeBatch = l.meshQUIC != nil && l.meshQUIC.gso.Load() && l.meshQUIC.cwnd.Load() >= 48<<10
		n := p.queue.take(owned[:limit], p)
		if n == 0 {
			select {
			case <-l.ctx.Done():
				return l.ctx.Err()
			case <-p.queue.ready:
			}
			continue
		}
		b := workspace[:0]
		bytes := uint64(0)
		for _, packet := range owned[:n] {
			data := packet.data[:packet.n]
			if l.allow != nil && !l.allow(data) {
				l.stats.drops.Add(1)
				continue
			}
			clampTCPMSS(data, mtu)
			b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
			b = append(b, data...)
			bytes += uint64(len(data))
		}
		start := time.Now()
		p.stream.SetWriteDeadline(start.Add(10 * time.Second))
		err := writeAll(p.stream, b)
		limit = meshWriteBatch(limit, n, time.Since(start))
		for _, packet := range owned[:n] {
			overlayPackets.Put(packet)
		}
		clear(owned[:n])
		if err != nil {
			return err
		}
		l.stats.overlayTX.Add(bytes)
		l.trafficTX.Add(bytes)
		p.tx.Add(bytes)
	}
}

func (p *meshTCPStream) receive(consume func([][]byte)) error {
	reader := bufio.NewReaderSize(p.stream, 64<<10)
	var storage [reliableBatchPackets][1502]byte
	var packets [reliableBatchPackets][]byte
	for {
		n := 0
		for n < len(storage) {
			header := storage[n][:2]
			if _, err := io.ReadFull(reader, header); err != nil {
				return err
			}
			size := int(binary.BigEndian.Uint16(header))
			if size < 20 || size > 1500 {
				return errors.New("invalid mesh TCP record length")
			}
			data := storage[n][:size+2]
			data[0] = 2
			data[1] = 0
			if _, err := io.ReadFull(reader, data[2:]); err != nil {
				return err
			}
			if data[2]>>4 != 4 || data[11] != 6 {
				return errors.New("invalid mesh TCP packet")
			}
			packets[n] = data
			n++
			if p.lanes != nil {
				p.lanes.streams[0].rx.Add(uint64(size))
			} else {
				p.rx.Add(uint64(size))
			}
			// Batch only complete buffered records; do not delay a lone ACK waiting
			// for another packet. Borrowed buffers live through synchronous consume.
			if reader.Buffered() < 2 {
				break
			}
			next, _ := reader.Peek(2)
			if reader.Buffered() < 2+int(binary.BigEndian.Uint16(next)) {
				break
			}
		}
		consume(packets[:n])
		clear(packets[:n])
	}
}

func (p *meshTCPStream) drain() {
	var packets [32]*overlayPacket
	for {
		n := p.queue.pop(packets[:])
		if n == 0 {
			return
		}
		for _, b := range packets[:n] {
			overlayPackets.Put(b)
		}
	}
}
