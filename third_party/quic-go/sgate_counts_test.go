package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/logging"
)

func TestShortHeaderCounters(t *testing.T) {
	var packets, datagrams, blocked uint64
	tracer := &logging.ConnectionTracer{SentShortHeaderCounts: func(d, b uint64) { packets++; datagrams += d; blocked += b }}
	c := Conn{logger: utils.DefaultLogger, tracer: tracer}
	frames := []ackhandler.Frame{{Frame: &wire.DatagramFrame{}}, {Frame: &wire.DatagramFrame{}}, {Frame: &wire.StreamDataBlockedFrame{}}, {Frame: &wire.DataBlockedFrame{}}, {Frame: &wire.PingFrame{}}}
	send := func() { c.logShortHeaderPacket(protocol.ConnectionID{}, nil, frames, nil, 1, 1, 0, 0, 1200, false) }
	send()
	if packets != 1 || datagrams != 2 || blocked != 2 {
		t.Fatal(packets, datagrams, blocked)
	}
	if !c.logger.Debug() {
		if n := testing.AllocsPerRun(100, send); n != 0 {
			t.Fatalf("expected allocation-free packet counters, got %v", n)
		}
	}
}

func TestShortHeaderACKClasses(t *testing.T) {
	var pure, mixed int
	tracer := &logging.ConnectionTracer{SentShortHeaderAck: func(only bool) {
		if only {
			pure++
		} else {
			mixed++
		}
	}}
	c := Conn{logger: utils.DefaultLogger, tracer: logging.NewMultiplexedConnectionTracer(tracer, &logging.ConnectionTracer{})}
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}
	c.logShortHeaderPacket(protocol.ConnectionID{}, ack, nil, nil, 1, 1, 0, 0, 64, false)
	for _, frame := range []wire.Frame{&wire.PingFrame{}, &wire.DatagramFrame{}} {
		frames := []ackhandler.Frame{{Frame: frame}}
		c.logShortHeaderPacket(protocol.ConnectionID{}, ack, frames, nil, 1, 1, 0, 0, 64, false)
		c.logShortHeaderPacket(protocol.ConnectionID{}, nil, frames, nil, 1, 1, 0, 0, 64, false)
	}
	if pure != 1 || mixed != 2 {
		t.Fatalf("pure %d mixed %d", pure, mixed)
	}
}
