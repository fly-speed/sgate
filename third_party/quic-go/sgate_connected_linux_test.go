package quic

import (
	"golang.org/x/sys/unix"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestSGATEConnectedECN(t *testing.T) {
	dst, rx := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	udp, err := net.DialUDP("udp4", nil, dst)
	require.NoError(t, err)
	defer udp.Close()
	raw, err := newConn(udp, true)
	require.NoError(t, err)
	require.False(t, raw.meshECT0)
	c := newSendConn(raw, dst, packetInfo{}, utils.DefaultLogger)
	c.wroteFirstPacket = true
	fn := newInlineWriter(c)
	require.NotNil(t, fn)
	for _, n := range []int{41, 2150} {
		sent, err := fn(make([]byte, n), protocol.ECT0, 0)
		require.NoError(t, err)
		require.True(t, sent)
		select {
		case p := <-rx:
			require.Equal(t, protocol.ECT0, p.ecn)
			p.buffer.Release()
		case <-time.After(time.Second):
			t.Fatal("missing ECN packet")
		}
	}
}

func TestSGATEConnectedDefaultMark(t *testing.T) {
	t.Run("initial", func(t *testing.T) { testConnectedDefaultMark(t, false) })
	t.Run("after-unmarked-run", func(t *testing.T) { testConnectedDefaultMark(t, true) })
}
func testConnectedDefaultMark(t *testing.T, transition bool) {
	dst, rx := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	udp, err := net.DialUDP("udp4", nil, dst)
	require.NoError(t, err)
	defer udp.Close()
	raw, err := newConn(&connectedTestSocket{udp}, true)
	require.NoError(t, err)
	require.True(t, raw.meshECT0)
	c := newSendConn(raw, dst, packetInfo{}, utils.DefaultLogger)
	c.wroteFirstPacket = true
	fn := newInlineWriter(c)
	require.NotNil(t, fn)
	if transition {
		for i := 0; i < 16; i++ {
			sent, err := fn([]byte("unmarked"), protocol.ECNNon, 0)
			require.NoError(t, err)
			require.True(t, sent)
			select {
			case pkt := <-rx:
				require.Equal(t, protocol.ECNNon, pkt.ecn)
				pkt.buffer.Release()
			case <-time.After(time.Second):
				t.Fatal("missing unmarked packet")
			}
		}
		fd, err := udp.SyscallConn()
		require.NoError(t, err)
		var tos int
		var sockErr error
		require.NoError(t, fd.Control(func(fd uintptr) { tos, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS) }))
		require.NoError(t, sockErr)
		require.Zero(t, tos)
	}
	for _, inline := range []bool{true, false} {
		for _, ecn := range []protocol.ECN{protocol.ECT0, protocol.ECNNon, protocol.ECT1, protocol.ECNUnsupported, protocol.ECT0} {
			p := []byte("mark")
			if inline {
				sent, e := fn(p, ecn, 0)
				require.NoError(t, e)
				require.True(t, sent)
			} else {
				_, e := raw.WritePacket(p, dst, nil, 0, ecn)
				require.NoError(t, e)
			}
			want := ecn
			if want == protocol.ECNUnsupported {
				want = protocol.ECNNon
			}
			select {
			case p := <-rx:
				require.Equal(t, want, p.ecn)
				p.buffer.Release()
			case <-time.After(time.Second):
				t.Fatal("missing datagram")
			}
		}
	}
}

type connectedTestSocket struct{ *net.UDPConn }

func (s *connectedTestSocket) MeshWriteSocket() *net.UDPConn { return s.UDPConn }
func (s *connectedTestSocket) WriteMsgUDP(b, oob []byte, _ *net.UDPAddr) (int, int, error) {
	return s.UDPConn.WriteMsgUDP(b, oob, nil)
}
func (s *connectedTestSocket) EnableMeshECT0() bool {
	fd, err := s.SyscallConn()
	if err != nil {
		return false
	}
	var setErr error
	return fd.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 2) }) == nil && setErr == nil
}

func TestSGATEInlineGSO(t *testing.T) {
	dst, rx := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	udp, err := net.DialUDP("udp4", nil, dst)
	require.NoError(t, err)
	defer udp.Close()
	raw, err := newConn(&connectedTestSocket{udp}, true)
	require.NoError(t, err)
	if !raw.capabilities().GSO {
		t.Skip("UDP_SEGMENT unavailable")
	}
	c := newSendConn(raw, dst, packetInfo{}, utils.DefaultLogger)
	c.wroteFirstPacket = true
	fn := newInlineWriter(c)
	require.NotNil(t, fn)
	data := make([]byte, 2550)
	data[1200], data[2400] = 1, 2
	sent, err := fn(data, protocol.ECT1, 1200)
	require.NoError(t, err)
	require.True(t, sent)
	for i, n := range []int{1200, 1200, 150} {
		select {
		case pkt := <-rx:
			require.Equal(t, protocol.ECT1, pkt.ecn)
			require.Len(t, pkt.data, n)
			require.Equal(t, byte(i), pkt.data[0])
			pkt.buffer.Release()
		case <-time.After(time.Second):
			t.Fatal("missing GSO segment")
		}
	}
}
