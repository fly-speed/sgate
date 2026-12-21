package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
	"net"
	"testing"
	"time"
)

func TestSGATEInlineUDP(t *testing.T) {
	dst, rx := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	udp, err := net.ListenUDP("udp4", nil)
	require.NoError(t, err)
	defer udp.Close()
	raw, err := newConn(udp, true)
	require.NoError(t, err)
	c := newSendConn(raw, dst, packetInfo{}, utils.DefaultLogger)
	require.Nil(t, newConfiguredSendQueue(c, false).(*sendQueue).inline)
	fn := newConfiguredSendQueue(c, true).(*sendQueue).inline
	require.NotNil(t, fn)
	sent, err := fn([]byte("initial"), protocol.ECT1, 0)
	require.NoError(t, err)
	require.False(t, sent)
	c.wroteFirstPacket = true
	sent, err = fn([]byte("inline"), protocol.ECT1, 0)
	require.NoError(t, err)
	require.True(t, sent)
	select {
	case p := <-rx:
		require.Equal(t, []byte("inline"), p.data)
		require.Equal(t, protocol.ECT1, p.ecn)
		p.buffer.Release()
	case <-time.After(time.Second):
		t.Fatal("missing datagram")
	}
}
