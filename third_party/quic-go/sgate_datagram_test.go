package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"testing"
	"time"
)

func TestSGATEDatagramCoalescingKeepsBoundariesAndRemainder(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "coalescing"}[enabled], func(t *testing.T) {
			ctrl := gomock.NewController(t)
			tp := newTestPacketPacker(t, ctrl, protocol.PerspectiveServer)
			tp.packer.coalesceDatagrams = enabled
			tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), !enabled).AnyTimes()
			tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42), protocol.PacketNumberLen2).AnyTimes()
			tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).Return(protocol.PacketNumber(42)).AnyTimes()
			tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(ctrl), nil).AnyTimes()
			tp.framer.EXPECT().HasData().AnyTimes()
			for _, size := range []int{100, 100, 900} {
				require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, size)}))
			}
			want := 1
			if enabled {
				want = 2
			}
			buffer := getPacketBuffer()
			packet, err := tp.packer.AppendPacket(buffer, 1000, time.Now(), protocol.Version1)
			require.NoError(t, err)
			require.Len(t, packet.Frames, want)
			require.False(t, packet.drainedDatagrams)
			require.LessOrEqual(t, len(buffer.Data), 1000)
			for _, f := range packet.Frames {
				require.Len(t, f.Frame.(*wire.DatagramFrame).Data, 100)
			}
			// An unsent frame must remain queued, even when it did not fit after
			// earlier DATAGRAMs. It still fits an otherwise empty next packet.
			if enabled {
				require.Len(t, tp.datagramQueue.Peek().Data, 900)
				buffer2 := getPacketBuffer()
				next, err := tp.packer.AppendPacket(buffer2, 1000, time.Now(), protocol.Version1)
				require.NoError(t, err)
				require.Len(t, next.Frames, 1)
				require.True(t, next.drainedDatagrams)
				require.Len(t, next.Frames[0].Frame.(*wire.DatagramFrame).Data, 900)
				require.Nil(t, tp.datagramQueue.Peek())
				buffer2.Release()
			} else {
				require.Len(t, tp.datagramQueue.Peek().Data, 100)
			}
			buffer.Release()
		})
	}
}

func TestSGATEDatagramDrainNeedsIdleSender(t *testing.T) {
	for _, mode := range []string{"empty", "last", "stream", "retry", "ack-deferred", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			tp := newTestPacketPacker(t, gomock.NewController(t), protocol.PerspectiveServer)
			tp.packer.coalesceDatagrams = mode != "disabled"
			tp.framer.EXPECT().HasData().Return(mode == "stream")
			if mode == "stream" {
				tp.framer.EXPECT().Append(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, nil, protocol.ByteCount(0))
			}
			if mode == "retry" {
				tp.retransmissionQueue.addAppData(&wire.PingFrame{})
			}
			if mode != "ack-deferred" {
				tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), gomock.Any()).Return(nil)
			}
			if mode != "empty" {
				require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte{1}}))
			}
			pl := tp.packer.composeNextPacket(1024, false, mode != "ack-deferred", time.Now(), protocol.Version1)
			require.Equal(t, mode == "last", pl.drainedDatagrams)
		})
	}
}

func TestSGATEMixedPacketRoom(t *testing.T) {
	for _, mode := range []string{"retry", "stream", "idle", "fits", "large"} {
		t.Run(mode, func(t *testing.T) {
			tp := newTestPacketPacker(t, gomock.NewController(t), protocol.PerspectiveServer)
			tp.packer.coalesceDatagrams = true
			tp.framer.EXPECT().HasData().Return(mode == "stream")
			if mode == "stream" {
				tp.framer.EXPECT().Append(gomock.Any(), gomock.Any(), protocol.ByteCount(421), gomock.Any(), gomock.Any()).Return(nil, nil, protocol.ByteCount(0))
			} else if mode != "idle" {
				tp.retransmissionQueue.addAppData(&wire.PingFrame{})
			}
			first, second := 600, 400
			if mode == "fits" {
				second = 162
			}
			if mode == "large" {
				first = 950
			}
			for _, size := range []int{first, second} {
				require.NoError(t, tp.datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, size)}))
			}
			pl := tp.packer.composeNextPacket(1024, false, false, time.Now(), protocol.Version1)
			require.False(t, pl.drainedDatagrams)
			if mode == "idle" || mode == "fits" {
				require.Nil(t, tp.datagramQueue.Peek())
			} else {
				require.Len(t, tp.datagramQueue.Peek().Data, second)
			}
			if mode == "large" {
				require.True(t, tp.retransmissionQueue.HasData(protocol.Encryption1RTT))
			} else if mode != "stream" && mode != "idle" {
				require.IsType(t, &wire.PingFrame{}, pl.frames[len(pl.frames)-1].Frame)
			}
		})
	}
}
