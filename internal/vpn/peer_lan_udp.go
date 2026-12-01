package vpn

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/transport/v5/netctx"
)

const peerLANUDPProtocol = "sgate-peer-udp-v1"

func (m *peerClient) lanUDPAvailable(i *iceSession) bool {
	_, ok := m.lanPairLocal(i, m.c.MTU+96)
	return ok
}
func peerDataDTLS(cert tls.Certificate, expected string) []dtls.Option {
	return []dtls.Option{dtls.WithCertificates(cert), dtls.WithInsecureSkipVerify(true), dtls.WithVerifyPeerCertificate(peerDataTLS(cert, expected, true).VerifyPeerCertificate), dtls.WithCipherSuites(dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret), dtls.WithSupportedProtocols(peerLANUDPProtocol), dtls.WithReplayProtectionWindow(4096), dtls.WithMTU(1200), dtls.WithFlightInterval(300 * time.Millisecond)}
}

// Both endpoints are exchanged over the authenticated QUIC control stream.
// Each must belong to the authenticated peer's same-subnet candidate set.
// No new NAT mapping is attempted; a blocked port keeps TCP/QUIC fallback.
func (m *peerClient) negotiateLANUDP(control controlChannel, ip netip.Addr, i *iceSession) (*dtls.Conn, error) {
	ctx, cancel := context.WithTimeout(i.ctx, 10*time.Second)
	defer cancel()
	control.SetDeadline(time.Now().Add(10 * time.Second))
	defer control.SetDeadline(time.Time{})
	physical, e := newICEPhysicalNet(m.c, ctx)
	if m.c.iceNet != nil {
		physical = m.c.iceNet
	}
	if e != nil {
		return nil, e
	}
	low := m.ip.Compare(ip) < 0
	var socket net.PacketConn
	var socketErr error
	var local netip.Addr
	if low {
		var available bool
		local, available = m.lanPairLocal(i, m.c.MTU+96)
		if available {
			socket, socketErr = physical.ListenPacket("udp", net.JoinHostPort(local.String(), "0"))
		} else {
			socketErr = errors.New("no common UDP LAN address")
		}
	}
	var candidate *dtls.Conn
	success := false
	defer func() {
		if !success {
			if candidate != nil {
				candidate.Close()
			} else if socket != nil {
				socket.Close()
			}
		}
	}()
	var remote peerMessage
	nonce := ""
	validEndpoint := func(s string) (netip.AddrPort, bool) {
		a, e := netip.ParseAddrPort(s)
		return a, e == nil && local.IsValid() && m.validLANEndpoint(i, local, a)
	}
	if low {
		offer := peerMessage{Kind: "data-udp-offer"}
		if socketErr == nil {
			offer.UDPDataEndpoint = socket.LocalAddr().String()
			nonce, e = randomNonce()
			if e != nil {
				return nil, e
			}
			offer.Secret = nonce
		}
		if e = writeJSON(control, offer); e != nil {
			return nil, e
		}
		if e = readJSON(control, &remote); e != nil {
			return nil, e
		}
		if remote.Kind != "data-udp-answer" {
			return nil, errors.New("invalid LAN UDP answer")
		}
	} else {
		var offer peerMessage
		if e = readJSON(control, &offer); e != nil {
			return nil, e
		}
		if offer.Kind != "data-udp-offer" {
			return nil, errors.New("invalid LAN UDP offer")
		}
		remote = offer
		nonce = offer.Secret
		answer := peerMessage{Kind: "data-udp-answer"}
		endpoint, parseErr := netip.ParseAddrPort(offer.UDPDataEndpoint)
		if parseErr == nil && len(nonce) == 64 {
			var available bool
			local, available = m.lanSourceForPeer(i, endpoint, m.c.MTU+96)
			if available {
				socket, socketErr = physical.ListenPacket("udp", net.JoinHostPort(local.String(), "0"))
			}
			if socket != nil && socketErr == nil {
				answer.UDPDataEndpoint = socket.LocalAddr().String()
			}
		}
		if e = writeJSON(control, answer); e != nil {
			return nil, e
		}
		if answer.UDPDataEndpoint == "" {
			remote.UDPDataEndpoint = ""
		}
	}
	endpoint, valid := validEndpoint(remote.UDPDataEndpoint)
	if socket != nil && socketErr == nil && valid && len(nonce) == 64 {
		packetSocket := netctx.NewPacketReadBatch(socket, reliableBatchPackets, 8192)
		options := peerDataDTLS(m.cert, i.d.Key)
		if low {
			opts := []dtls.ServerOption{dtls.WithClientAuth(dtls.RequireAnyClientCert)}
			for _, o := range options {
				opts = append(opts, o)
			}
			candidate, e = dtls.ServerWithOptions(packetSocket, net.UDPAddrFromAddrPort(endpoint), opts...)
		} else {
			opts := make([]dtls.ClientOption, 0, len(options))
			for _, o := range options {
				opts = append(opts, o)
			}
			candidate, e = dtls.ClientWithOptions(packetSocket, net.UDPAddrFromAddrPort(endpoint), opts...)
		}
		if e == nil {
			handshakeCtx, stop := context.WithTimeout(ctx, 4*time.Second)
			candidate.SetDeadline(time.Now().Add(4 * time.Second))
			e = candidate.HandshakeContext(handshakeCtx)
			stop()
			if e == nil {
				state, ok := candidate.ConnectionState()
				if !ok || state.NegotiatedProtocol != peerLANUDPProtocol {
					e = errors.New("invalid LAN UDP protocol")
				}
			}
			if e == nil {
				if low {
					token := make([]byte, len(nonce))
					_, e = io.ReadFull(candidate, token)
					if e == nil && !hmac.Equal(token, []byte(nonce)) {
						e = errors.New("LAN UDP session mismatch")
					}
				} else {
					_, e = io.WriteString(candidate, nonce)
				}
			}
		}
		if e != nil && candidate != nil {
			candidate.Close()
			candidate = nil
		}
	}
	result := peerMessage{Kind: "data-udp-result", PacketStream: candidate != nil}
	var answer peerMessage
	if low {
		e = readJSON(control, &answer)
		if e == nil {
			e = writeJSON(control, result)
		}
	} else {
		e = writeJSON(control, result)
		if e == nil {
			e = readJSON(control, &answer)
		}
	}
	if e != nil {
		return nil, e
	}
	if answer.Kind != "data-udp-result" {
		return nil, errors.New("invalid LAN UDP result")
	}
	if candidate != nil && answer.PacketStream {
		candidate.SetDeadline(time.Time{})
		success = true
		return candidate, nil
	}
	return nil, nil
}
