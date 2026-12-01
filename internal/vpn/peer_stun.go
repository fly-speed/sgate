package vpn

import (
	"context"
	"net"

	"github.com/pion/stun/v4"
)

// Binding requests share the P2P listener through quic-go's non-QUIC demux.
// TURN allocations are authenticated on the separate optional TURN listener.
func (s *Server) servePeerSTUN(ctx context.Context) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := s.peerListener.transport.ReadNonQUICPacket(ctx, buf)
		if err != nil {
			return
		}
		if !stun.IsMessage(buf[:n]) {
			continue
		}
		request := &stun.Message{Raw: buf[:n]}
		if request.Decode() != nil || request.Type != stun.BindingRequest {
			continue
		}
		udp, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		response, err := stun.Build(stun.NewTransactionIDSetter(request.TransactionID), stun.BindingSuccess, stun.XORMappedAddress{IP: udp.IP, Port: udp.Port}, stun.Fingerprint)
		if err == nil {
			s.peerListener.transport.WriteTo(response.Raw, addr)
		}
	}
}
