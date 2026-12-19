package quic

import (
	"fmt"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	mockackhandler "github.com/quic-go/quic-go/internal/mocks/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSGateDrainPacing(t *testing.T) {
	for _, gso := range []bool{true, false} {
		for _, last := range []bool{true, false} {
			t.Run(fmt.Sprintf("gso=%v/last=%v", gso, last), func(t *testing.T) {
				ctrl := gomock.NewController(t)
				sph := mockackhandler.NewMockSentPacketHandler(ctrl)
				tc := newServerTestConnection(t, ctrl, nil, gso, connectionOptHandshakeConfirmed(), connectionOptSentPacketHandler(sph))
				c := tc.conn
				q := newSendQueue(nil).(*sendQueue)
				c.sendQueue = q
				now := time.Now()
				deadline := now.Add(5 * time.Millisecond)
				sph.EXPECT().ECNMode(true).Return(protocol.ECT1).AnyTimes()
				sph.EXPECT().SentPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any())
				sph.EXPECT().SendMode(now).Return(ackhandler.SendPacingLimited).AnyTimes()
				sph.EXPECT().TimeUntilSend().Return(deadline).AnyTimes()
				tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(b *packetBuffer, _ protocol.ByteCount, _ time.Time, _ protocol.Version) (shortHeaderPacket, error) {
					b.Data = append(b.Data, 42)
					return shortHeaderPacket{drainedDatagrams: last}, nil
				})
				if gso {
					require.NoError(t, c.sendPacketsWithGSO(now))
				} else {
					require.NoError(t, c.sendPacketsWithoutGSO(now))
				}
				require.Len(t, q.queue, 1)
				item := <-q.queue
				defer item.buf.Release()
				require.Equal(t, []byte{42}, item.buf.Data)
				if last {
					require.True(t, c.pacingDeadline.IsZero(), "idle sender armed pacing timer")
				} else {
					require.Equal(t, deadline, c.pacingDeadline)
				}
			})
		}
	}
}
