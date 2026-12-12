//go:build linux

package vpn

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestHostServiceFirewallScopeAndLifecycle(t *testing.T) {
	var commands []string
	var applied string
	chain, hook := false, false
	f := &hostServiceFirewall{chain: "SGATEHOST99999999X1234abcd", device: "sgate0", network: netip.MustParsePrefix("10.77.0.0/16"), ip: netip.MustParseAddr("10.77.3.1"), policy: HostServices{Enabled: true, Sources: "server-b", Ports: "tcp:8000,udp:53"}}
	f.run = func(name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		commands = append(commands, line)
		switch args[2] {
		case "-S":
			if !chain {
				return "", fmt.Errorf("missing chain")
			}
		case "-C":
			if !hook {
				return "", fmt.Errorf("missing hook")
			}
		case "-I":
			hook = true
		case "-D":
			hook = false
		case "-X":
			chain = false
		}
		return "", nil
	}
	f.restore = func(rules string) error { applied = rules; chain = true; return nil }
	nodes := []MeshSnapshot{{ID: "server-b", IP: "10.77.2.1", Online: true}}
	if e := f.sync(nodes); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(applied, "-m conntrack --ctdir REPLY -j RETURN") || !strings.Contains(applied, "-s 10.77.2.1/32 -p tcp --dport 8000 -j ACCEPT") || !strings.Contains(applied, "-j RETURN") || !strings.Contains(applied, "-p tcp -j DROP") || !strings.Contains(applied, "-p udp -j DROP") {
		t.Fatal(applied)
	}
	joined := strings.Join(commands, "\n")
	if !strings.Contains(joined, "-i sgate0 -s 10.77.0.0/16 -d 10.77.3.1/32") || strings.Contains(joined, "FORWARD") || strings.Contains(joined, "OUTPUT") {
		t.Fatal(joined)
	}
	nodes[0].Online = false
	if e := f.sync(nodes); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(applied, "-j ACCEPT") {
		t.Fatal("offline source retained")
	}
	// UFW reload may remove both chain and hook. Reconcile repairs only ours.
	chain, hook = false, false
	nodes[0].Online = true
	if e := f.sync(nodes); e != nil || !chain || !hook {
		t.Fatalf("reload repair %v", e)
	}
	f.cleanup()
	if chain || hook {
		t.Fatal("rules leaked on stop")
	}
	for _, line := range commands {
		if strings.Contains(line, "-F ") && !strings.HasSuffix(line, f.chain) {
			t.Fatal("flushed administrator chain: " + line)
		}
	}
}
func TestHostServiceFirewallFailedReplaceKeepsOldPermissions(t *testing.T) {
	f := &hostServiceFirewall{chain: "SGATEHOST99999999X1234abcd", device: "sgate0", network: netip.MustParsePrefix("10.77.0.0/16"), ip: netip.MustParseAddr("10.77.3.1"), policy: HostServices{Enabled: true, Sources: "10.77.2.1", Ports: "tcp:8000"}, last: "previous"}
	calls := 0
	f.run = func(string, ...string) (string, error) { calls++; return "", nil }
	f.restore = func(string) error { return fmt.Errorf("restore rejected") }
	if f.sync(nil) == nil || f.last != "previous" || calls != 1 {
		t.Fatal("failed replacement published or changed hook")
	}
}
func TestHostServiceFirewallOrphanCleanupIsScoped(t *testing.T) {
	f := &hostServiceFirewall{device: "sgate0", network: netip.MustParsePrefix("10.77.0.0/16"), ip: netip.MustParseAddr("10.77.3.1")}
	own := "SGATEHOST99999999X1234abcd"
	live := fmt.Sprintf("SGATEHOST%dX1234abcd", os.Getpid())
	var removed []string
	f.run = func(_ string, args ...string) (string, error) {
		if args[2] == "-S" {
			return "-A INPUT -s 10.77.0.0/16 -d 10.77.3.1/32 -i sgate0 -m comment --comment \"sgate-host-services\" -j " + own + "\n-A INPUT -s 10.77.0.0/16 -d 10.77.3.1/32 -i eth0 -m comment --comment sgate-host-services -j SGATEHOST99999998X1234abcd\n-A INPUT -s 10.77.0.0/16 -d 10.77.3.1/32 -i sgate0 -m comment --comment sgate-host-services -j " + live, nil
		}
		removed = append(removed, strings.Join(args, " "))
		return "", nil
	}
	if e := f.cleanStale(); e != nil {
		t.Fatal(e)
	}
	if len(removed) != 3 {
		t.Fatal(removed)
	}
	for _, line := range removed {
		if !strings.Contains(line, own) {
			t.Fatal("touched unrelated chain: " + line)
		}
	}
}
func TestHostServiceDependencies(t *testing.T) {
	net := netip.MustParsePrefix("10.77.0.0/16")
	for _, p := range []HostServices{{Enabled: true}, {Enabled: true, Sources: "*"}, {Enabled: true, Sources: "192.0.2.1", Ports: "tcp:8000"}, {Enabled: true, Sources: "10.0.0.0/8", Ports: "tcp:8000"}} {
		if p.validate(net, true, true) == nil {
			t.Fatal(p)
		}
	}
	p := HostServices{Enabled: true, Sources: "server-b", Ports: "tcp:8000"}
	if p.validate(net, false, true) == nil || p.validate(net, true, false) == nil || p.validate(net, true, true) != nil {
		t.Fatal("dependency validation")
	}
}
