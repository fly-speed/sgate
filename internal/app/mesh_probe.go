package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"sgate/internal/cli"
	"sgate/internal/vpn"
)

func (c *controller) testMeshEndpoints(parent context.Context, id string, endpoints []string, fields map[string]string) ([]vpn.MeshEndpointProbe, error) {
	if err := vpn.ValidateMeshProbeTargets(id, endpoints); err != nil {
		return nil, err
	}
	paths, err := c.serverVPNFilePaths()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	overrides := append([]string(nil), c.overrides...)
	directory := filepath.Dir(c.path)
	processCtx := c.ctx
	values, valueErr := cli.ReadValues(c.path)
	flags := cli.CloneFlags(c.original)
	parseErr := cli.Parse(flags, c.args)
	c.mu.Unlock()
	if valueErr != nil || parseErr != nil {
		return nil, errors.New("cannot read mesh probe configuration")
	}
	localValue := func(key string) string {
		if slices.Contains(overrides, key) {
			return flags.Lookup(key).Value.String()
		}
		if value, ok := fields[key]; ok {
			return value
		}
		if value, ok := values[key]; ok {
			return value
		}
		return flags.Lookup(key).DefValue
	}
	network, err := netip.ParsePrefix(localValue("vpn-network"))
	if err != nil || !network.Addr().Is4() || network != network.Masked() || network.Bits() < 16 || network.Bits() > 30 {
		return nil, &vpn.ValidationError{Fields: []string{"vpn-network"}, Message: "本节点 vpn-network 必须是规范的 IPv4 网段，前缀长度为 16～30。"}
	}
	prefix := localValue("vpn-mesh-network")
	// Preserve static member files that contain the local node's address pool.
	if prefix == "" && paths["vpn-mesh-members-file"] != "" {
		if raw, e := os.ReadFile(paths["vpn-mesh-members-file"]); e == nil {
			rows, e := vpn.DecodeMeshMembers(raw)
			clear(raw)
			if e == nil {
				for _, row := range rows {
					if row.ID == localValue("vpn-mesh-node-id") && row.Pool.IsValid() {
						prefix = row.Pool.String()
						break
					}
				}
			}
		}
	}
	subnet, err := netip.ParsePrefix(prefix)
	if err != nil || !subnet.Addr().Is4() || subnet != subnet.Masked() || subnet.Bits() < network.Bits() || subnet.Bits() > 30 || !network.Contains(subnet.Addr()) {
		return nil, &vpn.ValidationError{Fields: []string{"vpn-mesh-network", "vpn-network"}, Message: "本节点 vpn-mesh-network 必须是 vpn-network 范围内的规范 IPv4 子网。"}
	}
	for _, key := range []string{"vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key"} {
		if value, ok := fields[key]; ok && !slices.Contains(overrides, key) {
			if value != "" && !filepath.IsAbs(value) {
				value = filepath.Join(directory, value)
			}
			paths[key] = value
		}
	}
	ca, err := os.ReadFile(paths["vpn-mesh-ca"])
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid mesh CA")
	}
	pair, err := tls.LoadX509KeyPair(paths["vpn-mesh-cert"], paths["vpn-mesh-key"])
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if processCtx != nil {
		stop := context.AfterFunc(processCtx, cancel)
		defer stop()
	}
	credentials := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}
	key := fields["vpn-mesh-peer-key"]
	if key == "" && paths["vpn-mesh-members-file"] != "" {
		data, e := os.ReadFile(paths["vpn-mesh-members-file"])
		if e == nil {
			rows, e := vpn.DecodeMeshMembers(data)
			clear(data)
			if e == nil {
				for _, row := range rows {
					if row.ID == id {
						key = row.Key
						break
					}
				}
			}
		}
	}
	results := vpn.ProbeMeshEndpoints(ctx, id, endpoints, credentials, key)
	vpn.CheckMeshProbeNetworks(results, network, subnet)
	return results, nil
}
