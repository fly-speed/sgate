package vpn

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// TCP IP packets need retransmission: dropping them at either the bounded
// application queue or QUIC DATAGRAM queue collapses the inner TCP window.
// Use a separately negotiated stream; control, probes, UDP and ICMP remain
// independent. Older peers continue to use the original datagram protocol.
// Override with -X for process managers that don't pass a service environment.
// An explicit SGATE_MESH_QUIC_CC always wins, including an empty value.
var meshQUICDefaultCC = "cubic"
var meshQUICDefaultReorder = "20"

func meshQUICConfig() *quic.Config {
	c := quicConfig()
	cc, ok := os.LookupEnv("SGATE_MESH_QUIC_CC")
	if !ok {
		cc = meshQUICDefaultCC
	}
	c.UseBBRCongestionControl = cc == "bbr"
	c.UseCubicCongestionControl = !c.UseBBRCongestionControl
	c.CoalesceDatagrams = true
	c.InlineSinglePackets = true
	c.PacketReorderingThreshold = 20
	if c.UseBBRCongestionControl {
		// A gap on a pinned bulk stream stalls delivery until repair.
		// Retain a per-process override for paths with substantial reordering.
		raw, ok := os.LookupEnv("SGATE_MESH_QUIC_BBR_REORDER")
		if !ok {
			raw = meshQUICDefaultReorder
		}
		if n, err := strconv.ParseUint(raw, 10, 8); err == nil && n >= 3 && n <= 64 {
			c.PacketReorderingThreshold = n
		}
	}
	c.Tracer = meshQUICTracerProfile(c.UseCubicCongestionControl, c.UseBBRCongestionControl, c.PacketReorderingThreshold)
	c.MaxIncomingStreams = 3 + meshLaneCount // control, TCP lanes, repair and sparse streams
	c.InitialStreamReceiveWindow = 256 << 10
	c.MaxStreamReceiveWindow = 8 << 20
	c.InitialConnectionReceiveWindow = 512 << 10
	c.MaxConnectionReceiveWindow = 16 << 20
	// Keep enough initial credit for the first MAX_STREAM_DATA round trip
	// on a long-haul mesh path. Auto-tuning and the hard caps stay unchanged.
	if c.UseBBRCongestionControl {
		c.InitialStreamReceiveWindow = 1 << 20
		c.InitialConnectionReceiveWindow = 2 << 20
	}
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
	stream, err := openMeshStream(auth, c, dial, meshTCPPreface)
	if err != nil {
		return nil, err
	}
	return &meshTCPStream{stream: stream, queue: newMeshTCPQueue()}, nil
}

func openMeshStream(auth context.Context, c connection, dial bool, preface string) (controlChannel, error) {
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
		b := make([]byte, len(preface))
		if dial {
			if _, err := io.WriteString(stream, preface); err != nil {
				return err
			}
		}
		if _, err := io.ReadFull(stream, b); err != nil {
			return err
		}
		if string(b) != preface {
			return errors.New("invalid mesh stream preface")
		}
		if !dial {
			_, err := io.WriteString(stream, preface)
			return err
		}
		return nil
	}
	if err := exchange(); err != nil {
		return nil, err
	}
	stream.SetDeadline(time.Time{})
	return stream, nil
}

// Validate a TUN segmentation burst before admitting any packet. Mixed
// flows, fragments, ACKs and handshake packets follow the ordinary path.
func meshTUNKey(batch [][]byte, mtu int) (meshFlowKey, bool) {
	var key meshFlowKey
	for i, b := range batch {
		if len(b) < 41 || len(b) > mtu || len(b) > 1500 || b[0] != 0x45 || b[9] != 6 ||
			int(binary.BigEndian.Uint16(b[2:])) != len(b) || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 ||
			b[33]&^byte(8) != 0x10 || b[32]>>4 < 5 || 20+int(b[32]>>4)*4 >= len(b) {
			return meshFlowKey{}, false
		}
		k := meshFlowKey(b[12:24])
		if i != 0 && k != key {
			return meshFlowKey{}, false
		}
		key = k
	}
	return key, len(batch) > 1
}

// Called with s.mu held. Select the route and pinned stream once. Each
// packet still consumes a queue slot and passes l.allow at write time.
func (s *Server) sendMeshTUNBatch(batch [][]byte) bool {
	k, ok := meshTUNKey(batch, s.cfg.MTU)
	if !ok {
		return false
	}
	dst := netip.AddrFrom4([4]byte(k[4:8]))
	if s.peers[dst] != nil {
		return false
	}
	n, ok := s.cfg.Mesh.owner(dst)
	if !ok || n.ID == s.cfg.Mesh.ID {
		return false
	}
	r, ok := s.mesh.route(n.ID)
	if !ok || r.link.meshTCP == nil || r.link.ctx.Err() != nil {
		return false
	}
	r.link.meshTCP.enqueueBatch(r.link, batch, k)
	return true
}

func (p *meshTCPStream) enqueueBatch(l *overlayLink, batch [][]byte, k meshFlowKey) {
	q := p.selectLane(batch[0], false).queue
	q.mu.Lock()
	now := time.Now()
	// A validated GSO burst contains data for one flow. Reserve the
	// whole burst once when appending to an active tail. Near capacity
	// use normal per-packet admission, including the new-flow reserve.
	if f := q.tail; f != nil && f.key == k && len(batch) <= meshTCPQueueSize-q.count {
		depth := q.count + len(batch)
		if q.shared != nil {
			depth = int(q.shared.Load()) + len(batch)
		}
		if depth <= meshTCPQueueSize && (q.shared == nil || q.shared.CompareAndSwap(int32(depth-len(batch)), int32(depth))) {
			for _, b := range batch {
				packet := overlayPackets.Get().(*overlayPacket)
				packet.transit = false
				packet.queuedAt = now
				packet.n = copy(packet.data[:], b)
				f.last.next = packet
				f.last = packet
			}
			f.depth += len(batch)
			q.count += len(batch)
			q.mu.Unlock()
			storeMax(&p.peak, uint64(depth))
			return
		}

	}
	peak, dropped := 0, 0
	for _, b := range batch {
		packet := overlayPackets.Get().(*overlayPacket)
		packet.transit = false
		packet.n = copy(packet.data[:], b)
		if depth := q.pushLocked(packet, k, now); depth > 0 {
			peak = max(peak, depth)
		} else {
			overlayPackets.Put(packet)
			dropped++
		}
	}
	q.mu.Unlock()
	storeMax(&p.peak, uint64(peak))
	if dropped > 0 {
		p.drops.Add(uint64(dropped))
		l.stats.drops.Add(uint64(dropped))
	}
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

// A six-record write takes about 7 ms at 1 MiB/s. The generic 6 ms
// threshold can strand a recovered bulk lane at six records and split
// every GSO burst. Only expand the next read of already queued data.
func meshNextWriteBatch(limit, n int, elapsed time.Duration, bulk bool) int {
	if bulk && limit == 6 && n == limit && elapsed <= 12*time.Millisecond {
		return 12
	}
	return meshWriteBatch(limit, n, elapsed)
}

// Optional per-lane diagnostics. The sender owns all counters.
var meshQueueTraceDuration string
var meshQueueTraceUntil = func() time.Time {
	d, err := time.ParseDuration(meshQueueTraceDuration)
	if err != nil || d <= 0 {
		return time.Time{}
	}
	return time.Now().Add(min(d, time.Hour))
}()

func (p *meshTCPStream) send(l *overlayLink, mtu int) error {
	// Bound the bytes already committed to a blocking QUIC write.
	var owned [24]*overlayPacket
	limit := len(owned)
	trace := !meshQueueTraceUntil.IsZero() && time.Now().Before(meshQueueTraceUntil)
	var next time.Time
	var writes, records, small int
	var wait, peak, shortPeak, writePeak time.Duration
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
			// Mesh peers validate equal MTUs at handshake. A stream
			// record can span QUIC packets, unlike a legacy DATAGRAM.
			clampTCPMSSLimit(data, mtu, mtu)
			b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
			b = append(b, data...)
			bytes += uint64(len(data))
		}
		start := time.Now()
		p.stream.SetWriteDeadline(start.Add(10 * time.Second))
		err := writeAll(p.stream, b)
		elapsed := time.Since(start)
		if trace {
			if next.IsZero() {
				next = start.Add(3 * time.Second)
			}
			writes++
			records += n
			writePeak = max(writePeak, elapsed)
			for _, packet := range owned[:n] {
				age := start.Sub(packet.queuedAt)
				wait += age
				peak = max(peak, age)
				if packet.n <= 512 {
					small++
					shortPeak = max(shortPeak, age)
				}
			}
			if !start.Before(next) {
				if records >= 32 {
					_, _, clamps := p.queue.state()
					log.Printf("mesh_lane ts=%d records=%d writes=%d small=%d wait_us=%d peak_us=%d small_peak_us=%d write_peak_us=%d clamps=%d drops=%d", start.UnixMilli(), records, writes, small, wait.Microseconds(), peak.Microseconds(), shortPeak.Microseconds(), writePeak.Microseconds(), clamps, p.drops.Load())
				}
				next = start.Add(3 * time.Second)
				writes, records, small = 0, 0, 0
				wait, peak, shortPeak, writePeak = 0, 0, 0, 0
				trace = start.Before(meshQueueTraceUntil)
			}
		}
		limit = meshNextWriteBatch(limit, n, elapsed, p.largeBatch && !owned[0].transit && owned[0].n >= 1000)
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
	var packets [reliableBatchPackets][]byte
	counter := &p.rx
	if p.lanes != nil {
		counter = &p.lanes.streams[0].rx
	}
	for {
		header, err := reader.Peek(2)
		if err != nil {
			return err
		}
		first := int(binary.BigEndian.Uint16(header))
		if first < 20 || first > 1500 {
			return errors.New("invalid mesh TCP record length")
		}
		// Wait only for the first record. Borrow one contiguous region,
		// including subsequent complete records, until consume returns.
		if _, err := reader.Peek(first + 2); err != nil {
			return err
		}
		buf, _ := reader.Peek(reader.Buffered())
		n, used := 0, 0
		for n < len(packets) && len(buf) >= 2 {
			size := int(binary.BigEndian.Uint16(buf))
			if size < 20 || size > 1500 || len(buf) < size+2 {
				break
			}
			data := buf[: size+2 : size+2]
			if data[2]>>4 != 4 || data[11] != 6 {
				return errors.New("invalid mesh TCP packet")
			}
			data[0], data[1] = 2, 0
			packets[n] = data
			n++
			used += len(data)
			buf = buf[len(data):]
		}
		counter.Add(uint64(used - 2*n))
		consume(packets[:n])
		clear(packets[:n])
		_, _ = reader.Discard(used)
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
