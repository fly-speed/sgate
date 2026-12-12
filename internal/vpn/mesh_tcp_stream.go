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
	c.MaxIncomingStreams = 2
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
	stream              controlChannel
	queue               chan *overlayPacket
	drops, peak, tx, rx atomic.Uint64
	acksCoalesced       atomic.Uint64
}

func openMeshTCPStream(ctx context.Context, c connection, dial bool) (*meshTCPStream, error) {
	// Only authenticated QUIC mesh connections may negotiate this capability.
	if _, ok := c.(quicConnection); !ok {
		return nil, errors.New("TCP stream requires QUIC")
	}
	auth, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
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
	stream.SetDeadline(time.Now().Add(8 * time.Second))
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
	return &meshTCPStream{stream: stream, queue: make(chan *overlayPacket, meshTCPQueueSize)}, nil
}

func (p *meshTCPStream) enqueue(l *overlayLink, data []byte) {
	packet := overlayPackets.Get().(*overlayPacket)
	packet.n = copy(packet.data[:], data)

	// Never block the shared TUN reader or a relay's receive loop. Queues have
	// fixed memory bounds, and excess load is visible in per-neighbor counters.
	select {
	case p.queue <- packet:
		storeMax(&p.peak, uint64(len(p.queue)))
	default:
		overlayPackets.Put(packet)
		p.drops.Add(1)
		l.stats.drops.Add(1)
	}
}

func (p *meshTCPStream) send(l *overlayLink, mtu int) error {
	var owned [32]*overlayPacket
	var workspace [32 * (1500 + 2)]byte
	for {
		var first *overlayPacket
		select {
		case <-l.ctx.Done():
			return l.ctx.Err()
		default:
		}
		select {
		case <-l.ctx.Done():
			return l.ctx.Err()
		case first = <-p.queue:
		}
		owned[0] = first
		n := 1
	drain:
		for n < len(owned) {
			select {
			case owned[n] = <-p.queue:
				n++
			default:
				break drain
			}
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
		p.stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
		err := writeAll(p.stream, b)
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
			var header [2]byte
			if _, err := io.ReadFull(reader, header[:]); err != nil {
				return err
			}
			size := int(binary.BigEndian.Uint16(header[:]))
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
			p.rx.Add(uint64(size))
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
	for {
		select {
		case b := <-p.queue:
			overlayPackets.Put(b)
		default:
			return
		}
	}
}
