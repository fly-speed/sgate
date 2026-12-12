//go:build linux

package vpn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type hostServiceFirewall struct {
	run           commandRunner
	restore       func(string) error
	chain, device string
	network       netip.Prefix
	ip            netip.Addr
	policy        HostServices
	last          string
}

func (f *hostServiceFirewall) hook(action string) []string {
	args := []string{"-w", "5", action, "INPUT"}
	if action == "-I" {
		args = append(args, "1")
	}
	return append(args, "-i", f.device, "-s", f.network.String(), "-d", f.ip.String()+"/32", "-m", "comment", "--comment", "sgate-host-services", "-j", f.chain)
}
func (f *hostServiceFirewall) cleanup() {
	if _, e := f.run("iptables", f.hook("-D")...); e != nil {
		if _, stillAttached := f.run("iptables", f.hook("-C")...); stillAttached == nil {
			return
		}
	} // Never flush a chain still referenced by our hook.
	f.run("iptables", "-w", "5", "-F", f.chain)
	f.run("iptables", "-w", "5", "-X", f.chain)
}
func (f *hostServiceFirewall) sync(nodes []MeshSnapshot) error {
	sources := f.policy.sources(f.network, nodes)
	ports, e := parseHostServicePorts(f.policy.Ports)
	if e != nil {
		return e
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*filter\n:%s - [0:0]\n-F %s\n-A %s -m conntrack --ctdir REPLY -j RETURN\n", f.chain, f.chain, f.chain)
	for _, source := range sources {
		for _, port := range ports {
			fmt.Fprintf(&b, "-A %s -s %s -p %s --dport %s -j ACCEPT\n", f.chain, source, port.protocol, port.port)
		}
	}
	fmt.Fprintf(&b, "-A %s -p tcp -j DROP\n-A %s -p udp -j DROP\n-A %s -j RETURN\nCOMMIT\n", f.chain, f.chain, f.chain)
	rules := b.String()
	_, exists := f.run("iptables", "-w", "5", "-S", f.chain)
	if exists != nil || rules != f.last {
		if e = f.restore(rules); e != nil {
			return fmt.Errorf("apply VPN host-service permissions: %w", e)
		}
		f.last = rules
	}
	if _, e = f.run("iptables", f.hook("-C")...); e != nil {
		if _, e = f.run("iptables", f.hook("-I")...); e != nil {
			return e
		}
	}
	return nil
}

// Clean only tagged orphan chains for this exact interface/address scope. Never
// remove a live process's rules or any UFW/Docker/administrator-owned chain.
func (f *hostServiceFirewall) cleanStale() error {
	rules, e := f.run("iptables", "-w", "5", "-S", "INPUT")
	if e != nil {
		return e
	}
	namePattern := regexp.MustCompile(`^SGATEHOST([0-9]+)X[0-9a-f]{8}$`)
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(strings.ReplaceAll(line, `"`, ""))
		if len(fields) < 4 {
			continue
		}
		target := fields[len(fields)-1]
		match := namePattern.FindStringSubmatch(target)
		if match == nil {
			continue
		}
		pid, _ := strconv.Atoi(match[1])
		if syscall.Kill(pid, 0) != syscall.ESRCH {
			continue
		}
		candidate := *f
		candidate.chain = target
		expected := candidate.hook("-D")[4:]
		matches := len(fields) == len(expected)+2 && fields[0] == "-A" && fields[1] == "INPUT"
		actual := map[string]string{}
		for i := 2; i+1 < len(fields); i += 2 {
			actual[fields[i]] = fields[i+1]
		}
		for i := 0; i+1 < len(expected); i += 2 {
			matches = matches && actual[expected[i]] == expected[i+1]
		}
		if !matches {
			continue
		}
		if _, e = f.run("iptables", candidate.hook("-D")...); e != nil {
			return e
		}
		if _, e = f.run("iptables", "-w", "5", "-F", target); e != nil {
			return e
		}
		if _, e = f.run("iptables", "-w", "5", "-X", target); e != nil {
			return e
		}
	}
	return nil
}
func StartHostServices(parent context.Context, s *Server, device string, p HostServices) (func(), error) {
	if e := p.validate(s.cfg.Network, true, s.cfg.Mesh != nil); e != nil {
		return nil, e
	}
	ip := s.cfg.gateway()
	if !ip.IsValid() || device == "" || strings.ContainsAny(device, " \n\t") {
		return nil, fmt.Errorf("invalid VPN host firewall interface/address")
	}
	f := &hostServiceFirewall{run: runCommand, device: device, ip: ip, network: s.cfg.Network, policy: p}
	f.restore = func(input string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "iptables-restore", "-w", "5", "--noflush")
		cmd.Stdin = strings.NewReader(input)
		out, e := cmd.CombinedOutput()
		if e != nil {
			return fmt.Errorf("iptables-restore: %w: %.1000s", e, out)
		}
		return nil
	}
	if _, e := exec.LookPath("iptables"); e != nil {
		if !p.Enabled {
			return func() {}, nil
		}
		return nil, e
	}
	if e := f.cleanStale(); e != nil && p.Enabled {
		return nil, e
	}
	if !p.Enabled {
		return func() {}, nil
	}
	var nonce [4]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	f.chain = "SGATEHOST" + strconv.Itoa(os.Getpid()) + "X" + hex.EncodeToString(nonce[:])
	if e := f.sync(s.MeshNodes()); e != nil {
		f.run("iptables", "-w", "5", "-F", f.chain)
		f.run("iptables", "-w", "5", "-X", f.chain)
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer f.cleanup()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if e := f.sync(s.MeshNodes()); e != nil && s.cfg.Logf != nil {
					s.cfg.Logf("VPN host-service firewall: %v", e)
				}
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { cancel(); <-done }) }, nil
}
