package vpn

import (
	"context"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/logging"
)

func TestMeshQUICMetricsPendingHandshakeCleanupAndIsolation(t *testing.T) {
	const id = quic.ConnectionTracingID(1 << 63)
	ctx := context.WithValue(context.Background(), quic.ConnectionTracingKey, id)
	tracer := meshQUICTracer(ctx, logging.PerspectiveClient, quic.ConnectionID{})
	value, ok := meshPendingQUICMetrics.Load(id)
	if !ok {
		t.Fatal("pending connection not tracked")
	}
	m := value.(*meshQUICMetrics)
	tracer.UpdatedMetrics(&logging.RTTStats{}, 32000, 1200, 1)
	tracer.LostPacket(0, 1, logging.PacketLossReorderingThreshold)
	tracer.SentShortHeaderCounts(2, 1)
	tracer.ReceivedShortHeaderCE(3)
	tracer.ReceivedShortHeaderCE(2)
	if m.snapshot().ECNCE != 3 || m.snapshot().FlowBlocked != 1 || tracer.SentShortHeaderPacket != nil || tracer.ReceivedShortHeaderPacket != nil {
		t.Fatal("unexpected mesh trace counters")
	}
	first := m.snapshot()
	tracer.LostPacket(0, 2, logging.PacketLossTimeThreshold)
	if first.DatagramPackets != 1 || first.DatagramFrames != 2 || first.Lost != 1 || m.snapshot().Lost != 2 || first.CWND != 32000 || first.ReorderingLoss != 1 || first.TimeLoss != 0 || m.snapshot().TimeLoss != 1 {
		t.Fatal("connection snapshot not isolated")
	}
	// Failed handshakes never reach accept: their metrics must not accumulate.
	tracer.ClosedConnection(context.Canceled)
	if _, ok := meshPendingQUICMetrics.Load(id); ok {
		t.Fatal("failed handshake leaked metrics")
	}
	next := meshQUICTracer(ctx, logging.PerspectiveClient, quic.ConnectionID{})
	value, _ = meshPendingQUICMetrics.LoadAndDelete(id)
	if value.(*meshQUICMetrics).snapshot().Lost != 0 {
		t.Fatal("new connection reused old counters")
	}
	next.ClosedConnection(nil)
}
