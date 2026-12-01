package vpn

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// A proven host/host LAN pair can carry TCP IP records over pinned mutual TLS.
// The encrypted ICE/QUIC control channel binds the listener and a fresh nonce
// to this session. Internet/NAT paths and failed LAN upgrades keep QUIC streams.
func (m *peerClient) lanTCPAvailable(i *iceSession) bool { _, ok := m.lanPairLocal(i, 0); return ok }
func (m *peerClient) lanPrefixes(minMTU int) []netip.Prefix {
	loopbackInterface := ""
	if configured, e := net.InterfaceByName(m.c.PeerInterface); e == nil && configured.Flags&net.FlagLoopback != 0 {
		// Explicit loopback diagnostics must never upgrade onto a real NIC.
		if !m.c.peerLANTest {
			return nil
		}
		loopbackInterface = configured.Name
	}
	interfaces, e := net.Interfaces()
	if e != nil {
		return nil
	}
	var out []netip.Prefix
	for _, iface := range interfaces {
		if loopbackInterface != "" && iface.Name != loopbackInterface {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.MTU < minMTU {
			continue
		}
		loop := iface.Flags&net.FlagLoopback != 0
		if loop && !m.c.peerLANTest || !loop && interfaceUnsafe(iface.Name) {
			continue
		}
		addrs, _ := iface.Addrs()
		connected := interfaceLANPrefixes(iface.Index)
		for _, raw := range addrs {
			prefix, e := netip.ParsePrefix(raw.String())
			if e != nil {
				continue
			}
			prefix = assignedLANPrefix(prefix, connected)
			ip := prefix.Addr().Unmap()
			if !ip.IsGlobalUnicast() && !(m.c.peerLANTest && ip.IsLoopback()) {
				continue
			}
			if minMTU > 0 && ip.IsLoopback() && !m.c.peerLANUDPTest {
				continue
			}
			out = append(out, prefix)
		}
	}
	return out
}
func (i *iceSession) knownLANRemote(ip netip.Addr) bool {
	if info := i.selected.Load(); info != nil && info.HostPair {
		if remote, e := netip.ParseAddrPort(info.Remote); e == nil && remote.Addr().Unmap() == ip.Unmap() {
			return true
		}
	}
	_, known := i.lanCandidateIPs.Load(ip.Unmap())
	return known
}
func (m *peerClient) validLANEndpoint(i *iceSession, local netip.Addr, endpoint netip.AddrPort) bool {
	if endpoint.Port() == 0 || !i.knownLANRemote(endpoint.Addr()) {
		return false
	}
	for _, prefix := range m.lanPrefixes(0) {
		if prefix.Addr().Unmap() == local.Unmap() && prefix.Contains(endpoint.Addr().Unmap()) {
			return true
		}
	}
	return false
}
func (m *peerClient) lanSourceForPeer(i *iceSession, endpoint netip.AddrPort, minMTU int) (netip.Addr, bool) {
	if endpoint.Port() == 0 || !i.knownLANRemote(endpoint.Addr()) {
		return netip.Addr{}, false
	}
	prefixes := m.lanPrefixes(minMTU)
	var preferred netip.Addr
	if info := i.selected.Load(); info != nil {
		if local, e := netip.ParseAddrPort(info.Local); e == nil {
			preferred = local.Addr().Unmap()
		}
	}
	for _, prefix := range prefixes {
		if prefix.Addr().Unmap() == preferred && prefix.Contains(endpoint.Addr().Unmap()) {
			return preferred, true
		}
	}
	for _, prefix := range prefixes {
		ip := prefix.Addr().Unmap()
		_, gathered := i.lanLocalIPs.Load(ip)
		if gathered && prefix.Contains(endpoint.Addr().Unmap()) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}
func (m *peerClient) lanPairLocal(i *iceSession, minMTU int) (netip.Addr, bool) {
	if info := i.selected.Load(); info != nil {
		if remote, e := netip.ParseAddrPort(info.Remote); e == nil {
			if local, ok := m.lanSourceForPeer(i, remote, minMTU); ok {
				return local, true
			}
		}
	}
	var local netip.Addr
	i.lanCandidateIPs.Range(func(k, v any) bool {
		ip, ok := m.lanSourceForPeer(i, netip.AddrPortFrom(k.(netip.Addr), 1), minMTU)
		if ok {
			local = ip
		}
		return !ok
	})
	return local, local.IsValid()
}
func (m *peerClient) lanAddresses(i *iceSession, minMTU int) []string {
	var out []string
	seen := make(map[netip.Addr]bool)
	for _, prefix := range m.lanPrefixes(minMTU) {
		ip := prefix.Addr().Unmap()
		if _, known := i.lanLocalIPs.Load(ip); known && !seen[ip] {
			out = append(out, ip.String())
			seen[ip] = true
		}
	}
	return out
}
func (m *peerClient) rememberLANAddresses(i *iceSession, addresses []string) bool {
	if len(addresses) > 64 {
		return false
	}
	for _, address := range addresses {
		ip, e := netip.ParseAddr(address)
		if e != nil || !ip.IsGlobalUnicast() && !(m.c.peerLANTest && ip.IsLoopback()) {
			return false
		}
		i.rememberLANRemoteIP(ip)
	}
	return true
}
func peerDataTLS(cert tls.Certificate, expected string, client bool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, InsecureSkipVerify: client, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"sgate-peer-tcp-v1"}, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 1 && fingerprint(raw[0]) == expected {
			return nil
		}
		return errors.New("LAN peer certificate mismatch")
	}}
}

func (m *peerClient) negotiateLANTCP(control controlChannel, ip netip.Addr, i *iceSession, fixed ...*icePathInfo) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(i.ctx, 8*time.Second)
	defer cancel()
	deadline := time.Now().Add(8 * time.Second)
	control.SetDeadline(deadline)
	defer control.SetDeadline(time.Time{})
	info := i.selected.Load()
	if len(fixed) > 0 {
		info = fixed[0]
	}
	if info == nil {
		info = &icePathInfo{}
	}
	var candidate net.Conn
	var laneListener net.Listener
	var laneDial func(context.Context) (net.Conn, error)
	laneSecret := ""
	wireless := false
	if m.ip.Compare(ip) < 0 {
		localIP, available := m.lanPairLocal(i, 0)
		if len(fixed) > 0 {
			local, e := netip.ParseAddrPort(info.Local)
			if e != nil {
				return nil, e
			}
			localIP = local.Addr()
			available = true
		}
		if !available {
			return nil, errors.New("no common physical LAN address")
		}
		local := netip.AddrPortFrom(localIP, 0)
		wireless = m.c.peerLANMultiTCPTest || nativeLANWireless(net.UDPAddrFromAddrPort(local))
		physical, e := newICEPhysicalNet(m.c, ctx)
		if m.c.iceNet != nil {
			physical = m.c.iceNet
		}
		if e != nil {
			return nil, e
		}
		nonce, nonceErr := randomNonce()
		if nonceErr != nil {
			return nil, nonceErr
		}
		laneSecret = nonce
		listener, e := physical.ListenTCP("tcp", &net.TCPAddr{IP: net.IP(local.Addr().AsSlice())})
		offer := peerMessage{Kind: "data-offer"}
		if e == nil {
			laneListener = listener
			if bounded, ok := listener.(interface{ SetDeadline(time.Time) error }); ok {
				bounded.SetDeadline(time.Now().Add(2 * time.Second))
			}
			offer.TCPDataEndpoint = listener.Addr().String()
			offer.Secret = nonce
			defer listener.Close()
		}
		if e = writeJSON(control, offer); e != nil {
			return nil, e
		}
		if offer.TCPDataEndpoint != "" {
			stop := context.AfterFunc(ctx, func() { listener.Close() })
			raw, e := listener.Accept()
			stop()
			if e == nil {
				raw.SetDeadline(time.Now().Add(2 * time.Second))
				secured := tls.Server(raw, peerDataTLS(m.cert, i.d.Key, false))
				if secured.HandshakeContext(ctx) == nil {
					token := make([]byte, len(nonce))
					if _, e = io.ReadFull(secured, token); e == nil && hmac.Equal(token, []byte(nonce)) {
						candidate = secured
					}
				}
				if candidate == nil {
					raw.Close()
				}
			}
		}
	} else {
		var offer peerMessage
		if e := readJSON(control, &offer); e != nil {
			return nil, e
		}
		if offer.Kind != "data-offer" {
			return nil, errors.New("invalid LAN data offer")
		}
		endpoint, e := netip.ParseAddrPort(offer.TCPDataEndpoint)
		localIP, allowed := m.lanSourceForPeer(i, endpoint, 0)
		if len(fixed) > 0 {
			expected, parseErr := netip.ParseAddrPort(info.Remote)
			local, localErr := netip.ParseAddrPort(info.Local)
			allowed = parseErr == nil && localErr == nil && endpoint.Addr() == expected.Addr()
			localIP = local.Addr()
		}
		if e == nil && endpoint.Port() != 0 && allowed && len(offer.Secret) == 64 {
			laneSecret = offer.Secret
			wireless = m.c.peerLANMultiTCPTest || nativeLANWireless(&net.UDPAddr{IP: net.IP(localIP.AsSlice())})
			laneDial = func(extraCtx context.Context) (net.Conn, error) {
				physical, err := newICEPhysicalNet(m.c, extraCtx)
				if m.c.iceNet != nil {
					physical = m.c.iceNet
				}
				if err != nil {
					return nil, err
				}
				return physical.DialTCP("tcp", &net.TCPAddr{IP: net.IP(localIP.AsSlice())}, net.TCPAddrFromAddrPort(endpoint))
			}
			dialCtx, stopDial := context.WithTimeout(ctx, 2*time.Second)
			defer stopDial()
			physical, createErr := newICEPhysicalNet(m.c, dialCtx)
			if m.c.iceNet != nil {
				physical = m.c.iceNet
			}
			if createErr != nil {
				return nil, createErr
			}
			raw, e := physical.DialTCP("tcp", &net.TCPAddr{IP: net.IP(localIP.AsSlice())}, net.TCPAddrFromAddrPort(endpoint))
			if e == nil {
				raw.SetDeadline(time.Now().Add(2 * time.Second))
				secured := tls.Client(raw, peerDataTLS(m.cert, i.d.Key, true))
				if secured.HandshakeContext(dialCtx) == nil {
					if _, e = io.WriteString(secured, offer.Secret); e == nil {
						candidate = secured
					}
				}
				if candidate == nil {
					raw.Close()
				}
			}
		}
	}
	// Both sides must agree before changing the data transport. A blocked TCP
	// listener gracefully falls back to the already authenticated QUIC path.
	result := peerMessage{Kind: "data-result", PacketStream: candidate != nil, TCPDataLanes: 4, LANWireless: wireless}
	var remote peerMessage
	var e error
	if m.ip.Compare(ip) < 0 {
		e = readJSON(control, &remote)
		if e == nil {
			e = writeJSON(control, result)
		}
	} else {
		e = writeJSON(control, result)
		if e == nil {
			e = readJSON(control, &remote)
		}
	}
	if e != nil {
		if candidate != nil {
			candidate.Close()
		}
		return nil, e
	}
	if remote.Kind != "data-result" {
		if candidate != nil {
			candidate.Close()
		}
		return nil, errors.New("invalid LAN data result")
	}
	if candidate != nil && remote.PacketStream {
		candidate.SetDeadline(time.Time{})
		if remote.TCPDataLanes >= 2 && remote.TCPDataLanes <= 4 && (wireless || remote.LANWireless) {
			return m.negotiateExtraLANTCP(ctx, control, i, candidate, laneListener, laneDial, laneSecret, min(4, remote.TCPDataLanes))
		}
		return candidate, nil
	}
	if candidate != nil {
		candidate.Close()
	}
	return nil, nil
}
