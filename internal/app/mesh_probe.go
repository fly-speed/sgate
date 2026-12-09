package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"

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
	c.mu.Unlock()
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
	return vpn.ProbeMeshEndpoints(ctx, id, endpoints, credentials, key), nil
}
