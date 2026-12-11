package vpn

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// This ALPN is strictly read-only. It never reaches meshNetwork.attach, whose
// deterministic direction and session-replacement rules remain unchanged.
var errMeshAccessDenied = errors.New("mesh IP/key access authentication rejected")

const meshProbeProtocol = "sgate-mesh-probe-v1"

type meshProbeInfo struct {
	AccessDenied bool   `json:"access_denied,omitempty"`
	Challenge    string `json:"challenge,omitempty"`
	Version      int    `json:"version"`
	ID           string `json:"id"`
	VPNIP        string `json:"vpn_ip"`
	NodeNetwork  string `json:"node_network"`
	VPNNetwork   string `json:"vpn_network"`
	Legacy       bool   `json:"legacy"`
}
type meshProbeRequest struct {
	Proof string `json:"proof,omitempty"`
	Kind  string `json:"kind"`
}

func (l *meshListener) probeInfo() meshProbeInfo {
	local := l.config.local()
	return meshProbeInfo{Version: 1, ID: l.config.ID, VPNIP: local.IP.String(), NodeNetwork: local.Pool.String(), VPNNetwork: l.network.String(), Legacy: l.config.addresses == nil}
}
func validMeshProbeClient(certs []*x509.Certificate) bool {
	return len(certs) > 0 && len(certs[0].DNSNames) == 1 && len(certs[0].DNSNames[0]) <= 253 && meshProbeIdentity.MatchString(certs[0].DNSNames[0])
}
func (l *meshListener) serveProbeConnection(c *meshConnection) {
	defer c.CloseWithError(0, "mesh probe complete")
	if !validMeshProbeClient(c.certs) {
		return
	}
	select {
	case l.probeGate <- struct{}{}:
		defer func() { <-l.probeGate }()
	default:
		return
	}
	ctx, cancel := context.WithTimeout(l.ctx, 3*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.CloseWithError(0, "mesh probe timeout") })
	defer stop()
	stream, err := c.AcceptStream(ctx)
	if err != nil {
		return
	}
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	var request meshProbeRequest
	if readJSON(stream, &request) != nil || request.Kind != "mesh-info" {
		return
	}
	if l.config.accessPolicy() != nil {
		id := c.certs[0].DNSNames[0]
		grant, err := l.config.accessGrant(id, c.RemoteAddr())
		if err != nil {
			_ = writeJSON(stream, meshProbeInfo{AccessDenied: true})
			_ = readJSON(stream, &request)
			return
		}
		nonce := meshNonce()
		if nonce == "" {
			return
		}
		if writeJSON(stream, meshProbeInfo{Challenge: nonce}) != nil {
			return
		}
		if readJSON(stream, &request) != nil || request.Kind != "mesh-info-auth" || !verifyMeshAccessProof(grant.Key, "mesh-probe", id, l.config.ID, nonce, request.Proof) {
			_ = writeJSON(stream, meshProbeInfo{AccessDenied: true})
			_ = readJSON(stream, &request)
			return
		}
	}
	if writeJSON(stream, l.probeInfo()) != nil {
		return
	}
	// Await acknowledgement so closing QUIC cannot discard an unread response.
	_ = readJSON(stream, &request)
}
func (l *meshListener) serveProbeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" || r.URL.RawQuery != "" || r.ContentLength > 0 || len(r.TransferEncoding) > 0 || r.Header.Get("Origin") != "" || r.TLS == nil || !validMeshProbeClient(r.TLS.PeerCertificates) {
		http.Error(w, "mesh probe authentication required", 403)
		return
	}
	select {
	case l.probeGate <- struct{}{}:
		defer func() { <-l.probeGate }()
	default:
		http.Error(w, "mesh probe busy", 429)
		return
	}
	if l.config.accessPolicy() != nil {
		id := r.TLS.PeerCertificates[0].DNSNames[0]
		address, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
		if err != nil {
			w.Header().Set("X-Sgate-Mesh-Access", "denied")
			http.Error(w, "mesh access denied", 403)
			return
		}
		grant, err := l.config.accessGrant(id, address)
		if err != nil {
			w.Header().Set("X-Sgate-Mesh-Access", "denied")
			http.Error(w, "mesh access denied", 403)
			return
		}
		nonce := meshProbeChallenge(r.TLS)
		if nonce == "" {
			w.Header().Set("X-Sgate-Mesh-Access", "denied")
			http.Error(w, "mesh access denied", 403)
			return
		}
		proof := r.Header.Get("X-Sgate-Mesh-Proof")
		if proof == "" {
			w.Header().Set("X-Sgate-Mesh-Challenge", nonce)
			w.WriteHeader(401)
			return
		}
		if !verifyMeshAccessProof(grant.Key, "mesh-probe", id, l.config.ID, nonce, proof) {
			w.Header().Set("X-Sgate-Mesh-Access", "denied")
			http.Error(w, "mesh access denied", 403)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(l.probeInfo())
}
func readMeshProbeHTTP(ctx context.Context, c *tls.Conn, address, id, from, key string) (meshProbeInfo, error) {
	var info meshProbeInfo
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	request, err := http.NewRequestWithContext(ctx, "GET", "https://"+address+"/mesh/probe", nil)
	if err != nil {
		return info, err
	}
	request.Close = false
	if err = request.Write(c); err != nil {
		return info, err
	}
	response, err := http.ReadResponse(bufio.NewReader(c), request)
	if err != nil {
		return info, err
	}
	if response.StatusCode == 401 && response.Header.Get("X-Sgate-Mesh-Challenge") != "" {
		nonce := response.Header.Get("X-Sgate-Mesh-Challenge")
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		response.Body.Close()
		if len(nonce) != 64 || key == "" {
			return info, errMeshAccessDenied
		}
		request.Header.Set("X-Sgate-Mesh-Proof", meshAccessProof(key, "mesh-probe", from, id, nonce))
		request.Close = true
		if err = request.Write(c); err != nil {
			return info, err
		}
		response, err = http.ReadResponse(bufio.NewReader(c), request)
		if err != nil {
			return info, err
		}
	}
	defer response.Body.Close()
	if response.StatusCode == 403 && response.Header.Get("X-Sgate-Mesh-Access") == "denied" {
		return info, errMeshAccessDenied
	}
	if response.StatusCode != 200 {
		return info, errors.New("mesh probe information unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return info, err
	}
	if len(data) > 4096 {
		return info, errors.New("mesh probe response too large")
	}
	err = json.Unmarshal(data, &info)
	return info, err
}
func readMeshProbeStream(ctx context.Context, c *meshConnection, id, from, key string) (meshProbeInfo, error) {
	var info meshProbeInfo
	if !c.probe {
		return info, errors.New("peer does not support mesh information probes")
	}
	stop := context.AfterFunc(ctx, func() { c.CloseWithError(0, "mesh probe canceled") })
	defer stop()
	stream, err := c.OpenStreamSync(ctx)
	if err != nil {
		return info, err
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	if err = writeJSON(stream, meshProbeRequest{Kind: "mesh-info"}); err != nil {
		return info, err
	}
	if err = readJSON(stream, &info); err != nil {
		return info, err
	}
	if info.Challenge != "" {
		if len(info.Challenge) != 64 || key == "" {
			return meshProbeInfo{}, errMeshAccessDenied
		}
		if err = writeJSON(stream, meshProbeRequest{Kind: "mesh-info-auth", Proof: meshAccessProof(key, "mesh-probe", from, id, info.Challenge)}); err != nil {
			return meshProbeInfo{}, err
		}
		info = meshProbeInfo{}
		if err = readJSON(stream, &info); err != nil {
			return info, err
		}
	}
	_ = writeJSON(stream, meshProbeRequest{Kind: "probe-done"})
	if info.AccessDenied {
		return meshProbeInfo{}, errMeshAccessDenied
	}
	return info, nil
}
func applyMeshProbeInfo(result *MeshEndpointProbe, id string, info meshProbeInfo, err error) {
	result.VPNIP, result.NodeNetwork, result.VPNNetwork, result.InfoError = "", "", "", ""
	result.Legacy = false
	if errors.Is(err, errMeshAccessDenied) {
		result.OK = false
		result.Stage = "access"
		result.Error = "组网接入认证失败：请检查实际来源外网 IP 和 KEY。"
		return
	}
	if err != nil {
		result.InfoError = "对端未提供地址信息，可能需要升级服务端。"
		return
	}
	network, e1 := netip.ParsePrefix(info.VPNNetwork)
	subnet, e2 := netip.ParsePrefix(info.NodeNetwork)
	ip, e3 := netip.ParseAddr(info.VPNIP)
	if info.Version != 1 || info.ID != id || e1 != nil || e2 != nil || e3 != nil || !network.Addr().Is4() || network != network.Masked() || network.Bits() < 16 || network.Bits() > 30 || !subnet.Addr().Is4() || subnet != subnet.Masked() || subnet.Bits() < network.Bits() || subnet.Bits() > 30 || !network.Contains(subnet.Addr()) || !meshHost(network, ip) || (!info.Legacy && !meshHost(subnet, ip)) {
		result.InfoError = "对端地址信息未通过校验。"
		return
	}
	result.Legacy = info.Legacy
	result.VPNIP = ip.String()
	result.NodeNetwork = subnet.String()
	result.VPNNetwork = network.String()
}
