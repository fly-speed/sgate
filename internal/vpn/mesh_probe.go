package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// MeshEndpointProbe reports authenticated reachability and optional read-only
// peer information. It never establishes a mesh session or installs routes.
type MeshEndpointProbe struct {
	VPNIP            string            `json:"vpn_ip,omitempty"`
	NodeNetwork      string            `json:"node_network,omitempty"`
	VPNNetwork       string            `json:"vpn_network,omitempty"`
	Legacy           bool              `json:"legacy,omitempty"`
	InfoError        string            `json:"info_error,omitempty"`
	AddressCheck     string            `json:"address_check,omitempty"`
	LocalVPNNetwork  string            `json:"local_vpn_network,omitempty"`
	LocalNodeNetwork string            `json:"local_node_network,omitempty"`
	FieldErrors      map[string]string `json:"field_errors,omitempty"`
	Endpoint         string            `json:"endpoint"`
	Transport        string            `json:"transport,omitempty"`
	OK               bool              `json:"ok"`
	Stage            string            `json:"stage"`
	ElapsedMS        int64             `json:"elapsed_ms"`
	Error            string            `json:"error,omitempty"`
}

// CheckMeshProbeNetworks runs only after the peer's authenticated address
// metadata was validated. A reachable endpoint is not necessarily mesh-ready.
func CheckMeshProbeNetworks(results []MeshEndpointProbe, network, subnet netip.Prefix) {
	for i := range results {
		r := &results[i]
		if !r.OK {
			continue
		}
		r.LocalVPNNetwork, r.LocalNodeNetwork = network.String(), subnet.String()
		remoteNetwork, e1 := netip.ParsePrefix(r.VPNNetwork)
		remoteSubnet, e2 := netip.ParsePrefix(r.NodeNetwork)
		if e1 != nil || e2 != nil || r.InfoError != "" {
			r.OK, r.Stage, r.AddressCheck = false, "config", "unavailable"
			r.Error = "外层端点可达，但组网地址检查未完成；请检查对端地址配置或升级对端。"
			continue
		}
		r.AddressCheck = "passed"
		fail := func(field, message string) {
			if r.FieldErrors == nil {
				r.FieldErrors = map[string]string{}
			}
			r.FieldErrors[field] = message
			r.OK, r.Stage, r.AddressCheck = false, "config", "failed"
			r.Error = "外层端点和接入授权可用，但组网地址配置存在冲突。"
		}
		if remoteNetwork != network {
			fail("vpn-network", "双方 vpn-network 不一致；请统一本节点与对端的整体 VPN 网段。")
		}
		if remoteSubnet.Overlaps(subnet) {
			fail("vpn-mesh-network", "双方节点网段重叠；请为各节点配置互不重叠的 vpn-mesh-network。")
		}
	}
}

var meshProbeIdentity = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)

func ValidateMeshProbeTargets(id string, endpoints []string) error {
	if len(id) == 0 || len(id) > 253 || !meshProbeIdentity.MatchString(id) {
		return errors.New("invalid mesh node identity")
	}
	if len(endpoints) == 0 || len(endpoints) > 8 {
		return errors.New("mesh probe requires 1..8 endpoints")
	}
	for _, endpoint := range endpoints {
		if len(endpoint) > 1024 || strings.ContainsAny(endpoint, "\r\n\x00") {
			return errors.New("invalid mesh endpoint")
		}
		_, address, err := meshEndpoint(endpoint)
		target, e := netip.ParseAddrPort(address)
		if err != nil || e != nil || !target.Addr().Is4() || target.Addr().IsUnspecified() || target.Addr().IsMulticast() || target.Port() == 0 {
			return errors.New("mesh endpoint requires a valid IPv4 address and port")
		}
	}
	return nil
}
func ProbeMeshEndpoints(ctx context.Context, id string, endpoints []string, credentials *tls.Config, accessKey ...string) []MeshEndpointProbe {
	results := make([]MeshEndpointProbe, len(endpoints))
	var wg sync.WaitGroup
	for i, endpoint := range endpoints {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = probeMeshEndpoint(ctx, id, endpoint, credentials, accessKey...) }()
	}
	wg.Wait()
	return results
}
func probeMeshEndpoint(parent context.Context, id, endpoint string, credentials *tls.Config, accessKeys ...string) (result MeshEndpointProbe) {
	started := time.Now()
	result.Endpoint = endpoint
	result.Stage = "transport"
	defer func() { result.ElapsedMS = time.Since(started).Milliseconds() }()
	if err := ValidateMeshProbeTargets(id, []string{endpoint}); err != nil {
		result.Stage = "config"
		result.Error = err.Error()
		return
	}
	wire, address, _ := meshEndpoint(endpoint)
	result.Transport = wire
	if credentials == nil || credentials.InsecureSkipVerify || credentials.RootCAs == nil || len(credentials.Certificates) == 0 {
		result.Stage = "config"
		result.Error = "mesh probe requires trusted CA and node certificate"
		return
	}
	key := ""
	if len(accessKeys) > 0 {
		key = accessKeys[0]
	}
	from := meshCertificateID(credentials)
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	if wire == "tcp" || wire == "wss" {
		result.Stage = "tls"
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		if err != nil {
			result.Stage = "connect"
			result.Error = err.Error()
			return
		}
		defer raw.Close()
		config := credentials.Clone()
		config.MinVersion = tls.VersionTLS13
		config.ServerName = id
		config.NextProtos = []string{"http/1.1"}
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || len(state.PeerCertificates[0].DNSNames) != 1 || state.PeerCertificates[0].DNSNames[0] != id {
				return errors.New("mesh certificate identity mismatch")
			}
			return nil
		}
		conn := tls.Client(raw, config)
		if err = conn.HandshakeContext(ctx); err != nil {
			result.Error = err.Error()
			return
		}
		result.OK = true
		info, err := readMeshProbeHTTP(ctx, conn, address, id, from, key)
		applyMeshProbeInfo(&result, id, info, err)
		return
	}
	result.Stage = map[string]string{"udp": "dtls", "quic": "quic"}[wire]
	conn, err := dialMeshTransportMode(ctx, MeshMember{ID: id}, endpoint, credentials, &Stats{}, true)
	if err != nil {
		result.Error = err.Error()
		return
	}
	defer conn.CloseWithError(0, "connectivity probe complete")
	result.OK = true
	info, err := readMeshProbeStream(ctx, conn, id, from, key)
	applyMeshProbeInfo(&result, id, info, err)
	return
}
