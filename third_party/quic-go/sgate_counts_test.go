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
