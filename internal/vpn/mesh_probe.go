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
	VPNIP       string `json:"vpn_ip,omitempty"`
	NodeNetwork string `json:"node_network,omitempty"`
	VPNNetwork  string `json:"vpn_network,omitempty"`
	Legacy      bool   `json:"legacy,omitempty"`
	InfoError   string `json:"info_error,omitempty"`
	Endpoint    string `json:"endpoint"`
	Transport   string `json:"transport,omitempty"`
	OK          bool   `json:"ok"`
	Stage       string `json:"stage"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	Error       string `json:"error,omitempty"`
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
