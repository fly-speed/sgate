package app

import (
	"context"
	"strings"
	"time"

	"sgate/internal/cli"
	"sgate/internal/vpn"
)

func (c *controller) testVPN(parent context.Context, fields map[string]string) (vpn.ProbeResult, error) {
	return c.runVPNProbe(parent, fields, nil)
}

func (c *controller) runVPNProbe(parent context.Context, fields map[string]string, credentials *vpn.ProbeCredentials) (vpn.ProbeResult, error) {
	c.mu.Lock()
	fs := cli.CloneFlags(c.original)
	args := append([]string(nil), c.args...)
	processCtx := c.ctx
	overrides := map[string]bool{}
	for _, key := range c.overrides {
		overrides[key] = true
	}
	c.mu.Unlock()
	started := time.Now()
	fail := func(stage string, err error) (vpn.ProbeResult, error) {
		return vpn.ProbeResult{Stage: stage, Error: err.Error(), ElapsedMS: time.Since(started).Milliseconds()}, nil
	}
	// Test settings only: this local flag set does not change the running mode.
	// Force parsing dormant file VPN values, then apply draft values except CLI
	// overrides, which retain the same priority as normal application startup.
	for key, value := range fields {
		if key != "vpn-mode" && !overrides[key] {
			args = append(args, "-"+key+"="+value)
		}
	}
	args = append(args, "-vpn-mode=both")
	if err := cli.Parse(fs, args); err != nil {
		return fail("config", err)
	}
	var p *vpn.Prepared
	var err error
	if credentials != nil {
		p, err = vpn.PrepareClientProbe(fs, *credentials)
	} else {
		p, err = vpn.Prepare("client", fs)
	}
	if err != nil {
		return fail("config", err)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if processCtx != nil {
		stop := context.AfterFunc(processCtx, cancel)
		defer stop()
	}
	config, _, err := p.Resolve(ctx)
	if err != nil {
		return fail("resolve", err)
	}
	result := vpn.Probe(ctx, config)
	result.ElapsedMS = time.Since(started).Milliseconds()
	// Preserve the configured hostname for a useful certificate diagnostic.
	if u := fs.Lookup("vpn-server"); u != nil {
		result.Target = strings.TrimSpace(u.Value.String())
	}
	return result, nil
}

// Validate drafts using effective CLI overrides, without saving or opening TUNs.
func (c *controller) validateServerVPN(fields map[string]string, parameters bool) error {
	c.mu.Lock()
	fs := cli.CloneFlags(c.original)
	args := append([]string(nil), c.args...)
	overrides := append([]string(nil), c.overrides...)
	c.mu.Unlock()
	for key, value := range fields {
		overridden := false
		for _, k := range overrides {
			if k == key {
				overridden = true
				break
			}
		}
		if key != "vpn-mode" && !overridden {
			args = append(args, "-"+key+"="+value)
		}
	}
	// Parse dormant VPN settings even if the running service has VPN disabled.
	args = append(args, "-vpn-mode=both")
	if err := cli.Parse(fs, args); err != nil {
		return err
	}
	if parameters {
		return vpn.ValidateServerParameters(fs)
	}
	prepared, err := vpn.Prepare("server", fs)
	if err != nil {
		return err
	}
	return c.validateKnownMeshAddresses(prepared.Config.Mesh)
}

// Check mesh dependencies independently of unfinished VPN/proxy initialization.
func (c *controller) validateVPNMesh(path string) error {
	c.mu.Lock()
	fs := cli.CloneFlags(c.original)
	args := append([]string(nil), c.args...)
	c.mu.Unlock()
	args = append(args, "-config="+path, "-vpn-mode=both")
	if err := cli.Parse(fs, args); err != nil {
		return err
	}
	mesh, err := vpn.MeshFromSettings(fs)
	if err != nil {
		return err
	}
	return c.validateKnownMeshAddresses(mesh)
}

func (c *controller) validateKnownMeshAddresses(mesh *vpn.MeshConfig) error {
	if mesh == nil {
		return nil
	}
	c.mu.Lock()
	var worker *vpnWorker
	if c.worker != nil {
		worker = c.worker.vpn
	}
	c.mu.Unlock()
	return vpn.ValidateKnownMeshAddresses(mesh, worker.snapshot().MeshNodes)
}
