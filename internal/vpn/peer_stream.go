package vpn

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"runtime"
	"time"

	"github.com/quic-go/quic-go"
)

// TCP IP packets use a separate QUIC stream after both peers negotiate it.
// UDP/ICMP and old peers retain unreliable DATAGRAM delivery. The stream has
// independent framing and receive windows; peer control never waits for an IP
// record to be decoded. QUIC supplies congestion control and loss recovery.
type quicDataSocket struct {
	*quic.Stream
	connection *quic.Conn
}

func (s *quicDataSocket) LocalAddr() net.Addr  { return s.connection.LocalAddr() }
func (s *quicDataSocket) RemoteAddr() net.Addr { return s.connection.RemoteAddr() }
func (s *quicDataSocket) Close() error         { s.CancelRead(0); s.CancelWrite(0); return s.Stream.Close() }

func (m *peerClient) attachICEData(conn *quic.Conn, control *quic.Stream, ip netip.Addr, path *iceSession, enabled, lanTCP, lanUDP bool) {
	if !enabled {
		m.attachPath(conn, control, ip, path, nil)
		return
	}
	if lanUDP {
		raw, err := m.negotiateLANUDP(control, ip, path)
		if err != nil {
			return
		}
		if raw != nil {
			pipe := peerDatagramPipe(raw)
			if lanTCP {
				tcp, err := m.negotiateLANTCP(control, ip, path, &icePathInfo{HostPair: true, Local: raw.LocalAddr().String(), Remote: raw.RemoteAddr().String()})
				if err != nil {
					pipe.CloseWithError(0, "LAN data negotiation failed")
					return
				}
				if tcp != nil {
					pipe.records = newServerRecordConnection(tcp)
					pipe.records.writeBatchBytes = reliableTLSBatchBytes
					// Linux has native sendmmsg/GSO for UDP. Other platforms can
					// batch TLS writes; both receive paths remain available.
					pipe.useRecords = (runtime.GOOS != "linux" && !m.c.peerLANUDPTest) || m.c.peerLANPreferTCPTest || nativeTLSLanes(tcp) > 1
					if pipe.useRecords {
						pipe.raw = tcp
					}
				}
			}
			stop := context.AfterFunc(conn.Context(), func() { pipe.CloseWithError(0, "peer control stopped") })
			defer stop()
			defer pipe.CloseWithError(0, "LAN UDP peer data stopped")
			m.attachPath(conn, control, ip, path, nil, pipe)
			return
		}
	}
	if lanTCP {
		raw, err := m.negotiateLANTCP(control, ip, path)
		if err != nil {
			return
		}
		if raw != nil {
			records := newServerRecordConnection(raw)
			records.writeBatchBytes = reliableTLSBatchBytes
			stop := context.AfterFunc(conn.Context(), func() { records.finish(io.EOF) })
			defer stop()
			defer records.CloseWithError(0, "LAN peer data stopped")
			m.attachPath(conn, control, ip, path, nil, peerRecordPipe(records))
			return
		}
	}
	ctx, cancel := context.WithTimeout(path.ctx, 5*time.Second)
	defer cancel()
	var stream *quic.Stream
	var err error
	if m.ip.Compare(ip) < 0 {
		stream, err = conn.OpenStreamSync(ctx)
		if err == nil {
			stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err = stream.Write([]byte{recordPing, 0, 0}) // activate the stream before waiting for IP traffic
			stream.SetWriteDeadline(time.Time{})
		}
	} else {
		stream, err = conn.AcceptStream(ctx)
	}
	if err != nil {
		return
	}
	records := newServerRecordConnection(&quicDataSocket{Stream: stream, connection: conn})
	records.writeBatchBytes = reliableTLSBatchBytes
	defer records.CloseWithError(0, "peer data stopped")
	m.attachPath(conn, control, ip, path, nil, peerRecordPipe(records))
}
func encodePeerProbe(sequence uint64, reply bool) []byte {
	b := make([]byte, 10)
	b[0] = 3
	if reply {
		b[1] = 1
	}
	binary.BigEndian.PutUint64(b[2:], sequence)
	return b
}
