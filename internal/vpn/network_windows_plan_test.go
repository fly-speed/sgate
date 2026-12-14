package vpn

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf16"
)

func decodedPowerShell(t *testing.T, args []string) string {
	t.Helper()
	b, e := base64.StdEncoding.DecodeString(args[len(args)-1])
	if e != nil {
		t.Fatal(e)
	}
	words := make([]uint16, len(b)/2)
	for i := range words {
		words[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(words))
}
func windowsNetworkFixture() NetworkOptions {
	return NetworkOptions{Interface: "sgate VPN 'test'", Network: netip.MustParsePrefix("10.77.0.0/24"), ClientIP: netip.MustParseAddr("10.77.0.2"), Endpoint: netip.MustParseAddr("192.0.2.1"), MTU: 1280, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}, DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, BlockIPv6: true}
}
func TestWindowsNetworkRollbackAndExistingEndpointRoute(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, fail := range []bool{false, true} {
			var commands []string
			run := func(name string, args ...string) (string, error) {
				if name != "powershell.exe" {
					t.Fatal(name)
				}
				script := decodedPowerShell(t, args)
				commands = append(commands, script)
				switch {
				case strings.Contains(script, "Find-NetRoute"):
					return `{"InterfaceIndex":4,"InterfaceAlias":"Ethernet","NextHop":"192.168.1.1"}`, nil
				case strings.Contains(script, "if (Get-NetRoute"):
					if existing {
						return "existing", nil
					}
					return "created", nil
				case strings.Contains(script, "Get-NetAdapter"):
					return "19", nil
				case fail && strings.Contains(script, "-ServerAddresses"):
					return "", errors.New("injected DNS failure")
				}
				return "", nil
			}
			undo, err := applyWindowsNetwork(windowsNetworkFixture(), run, windowsFixtureInterfaces)
			if fail {
				if err == nil {
					t.Fatal("failure ignored")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				undo()
			}
			joined := strings.Join(commands, "\n")
			if !strings.Contains(joined, "'sgate VPN ''test''' ") || !strings.Contains(joined, "Remove-NetIPAddress -InterfaceIndex 19") || !strings.Contains(joined, "Remove-NetRoute -InterfaceIndex 19") {
				t.Fatal("missing quoting or rollback", joined)
			}
			removedPin := strings.Contains(joined, "Remove-NetRoute -DestinationPrefix '192.0.2.1/32'")
			if removedPin == existing {
				t.Fatal("endpoint route ownership was not preserved")
			}
			if !strings.Contains(joined, "'::/1'") || !strings.Contains(joined, "'8000::/1'") {
				t.Fatal("IPv6 block routes missing")
			}
			if strings.Contains(joined, "Set-DnsClientServerAddress -InterfaceIndex 4") || strings.Contains(joined, "Remove-NetIPAddress -InterfaceIndex 4") {
				t.Fatal("physical interface was changed")
			}
		}
	}
}
func TestWindowsNetworkRejectsRecursiveEndpointBeforeMutation(t *testing.T) {
	run := func(_ string, args ...string) (string, error) {
		s := decodedPowerShell(t, args)
		if !strings.Contains(s, "Find-NetRoute") {
			t.Fatal("mutated before rejecting recursive route")
		}
		return `{"InterfaceIndex":19,"InterfaceAlias":"sgateVPN","NextHop":"0.0.0.0"}`, nil
	}
	if _, err := applyWindowsNetwork(windowsNetworkFixture(), run, windowsFixtureInterfaces); err == nil {
		t.Fatal("recursive endpoint accepted")
	}
}

func TestWindowsWhitelistNetwork(t *testing.T) {
	o := windowsNetworkFixture()
	o.IPWhitelist = []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("198.51.100.0/24")}
	added, removed := 0, 0
	run := func(name string, args ...string) (string, error) {
		script := decodedPowerShell(t, args)
		switch {
		case strings.Contains(script, "Find-NetRoute"):
			return `{"InterfaceIndex":4,"InterfaceAlias":"Ethernet","NextHop":"192.168.1.1"}`, nil
		case strings.Contains(script, "if (Get-NetRoute"):
			return "existing", nil
		case strings.Contains(script, "Get-NetAdapter"):
			return "19", nil
		case strings.Contains(script, "Set-DnsClientServerAddress"):
			t.Fatal("assigned whitelisted DNS to tunnel")
		}
		if strings.Contains(script, "-NetRoute -InterfaceIndex 19") {
			if strings.Contains(script, "New-NetRoute") {
				added++
			} else if strings.Contains(script, "Remove-NetRoute") {
				removed++
			}
			_, tail, ok := strings.Cut(script, "-DestinationPrefix '")
			if !ok {
				t.Fatal(script)
			}
			raw, _, _ := strings.Cut(tail, "'")
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, excluded := range o.IPWhitelist {
				if prefix.Overlaps(excluded) {
					t.Fatal("installed whitelisted route", script)
				}
			}
		}
		return "", nil
	}
	undo, err := applyWindowsNetwork(o, run, windowsFixtureInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	undo()
	if added == 0 || removed != added {
		t.Fatal("split routes not restored", added, removed)
	}
}

func windowsFixtureInterfaces() ([]net.Interface, error) {
	return []net.Interface{{Index: 19, Name: windowsNetworkFixture().Interface}}, nil
}

func TestWindowsCleanupAfterWintunRemoval(t *testing.T) {
	for _, tc := range []struct {
		name string
		list []net.Interface
		err  error
		full bool
	}{
		{"gone", nil, nil, false},
		{"reused", []net.Interface{{Index: 19, Name: "Ethernet"}}, nil, false},
		{"lookup failed", nil, errors.New("enumeration failed"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var commands []string
			run := func(_ string, args ...string) (string, error) {
				s := decodedPowerShell(t, args)
				commands = append(commands, s)
				switch {
				case strings.Contains(s, "Find-NetRoute"):
					return `{"InterfaceIndex":4,"InterfaceAlias":"Ethernet","NextHop":"192.168.1.1"}`, nil
				case strings.Contains(s, "if (Get-NetRoute"):
					return "created", nil
				case strings.Contains(s, "Get-NetAdapter"):
					return "19", nil
				}
				return "", nil
			}
			undo, err := applyWindowsNetwork(windowsNetworkFixture(), run, func() ([]net.Interface, error) { return tc.list, tc.err })
			if err != nil {
				t.Fatal(err)
			}
			commands = nil
			undo()
			undo()
			all := strings.Join(commands, "\n")
			if strings.Count(all, "Remove-NetRoute -DestinationPrefix '192.0.2.1/32'") != 1 || strings.Contains(all, "-InterfaceIndex 19") != tc.full || (!tc.full && len(commands) != 1) {
				t.Fatal(all)
			}
		})
	}
}

func TestWindowsReadinessRollback(t *testing.T) {
	var commands []string
	fail := errors.New("not ready")
	run := func(_ string, args ...string) (string, error) {
		s := decodedPowerShell(t, args)
		commands = append(commands, s)
		switch {
		case strings.Contains(s, "Find-NetRoute"):
			return `{"InterfaceIndex":4,"InterfaceAlias":"Ethernet","NextHop":"192.168.1.1"}`, nil
		case strings.Contains(s, "if (Get-NetRoute"):
			return "created", nil
		case strings.Contains(s, "Get-NetAdapter"):
			return "19", nil
		case strings.Contains(s, "Preferred") && strings.Contains(s, "Get-NetRoute -InterfaceIndex 19") && strings.Contains(s, "Get-NetIPAddress -InterfaceIndex 19"):
			return "", fail
		}
		return "", nil
	}
	_, err := applyWindowsNetwork(windowsNetworkFixture(), run, windowsFixtureInterfaces)
	if !errors.Is(err, fail) || !strings.Contains(strings.Join(commands, " "), "Remove-NetIPAddress") {
		t.Fatal(err, commands)
	}
}
