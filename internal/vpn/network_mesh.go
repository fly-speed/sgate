package vpn

import (
	"errors"
	"regexp"
	"runtime"
	"strconv"
)

// Mesh-only network setup owns just its interface/address/overlay route. It
// never changes default routes, DNS, forwarding sysctls or NAT rules.
func applyMeshNetwork(o NetworkOptions, run commandRunner) (cleanup func(), err error) {
	if !meshHost(o.Network, o.NodeIP) || o.Interface == "" {
		return nil, errors.New("invalid mesh interface or node IP")
	}
	t := &networkTransaction{run: run, logf: o.Logf}
	defer func() {
		if err != nil {
			t.close()
		}
	}()
	switch runtime.GOOS {
	case "linux":
		var existing string
		existing, err = run("ip", "-4", "route", "show", o.Network.String())
		if err != nil {
			return nil, err
		}
		if existing != "" {
			return nil, errors.New("mesh subnet conflicts with an existing route")
		}
		err = t.step("ip", []string{"addr", "add", o.NodeIP.String() + "/32", "dev", o.Interface}, t.reverse("ip", "addr", "del", o.NodeIP.String()+"/32", "dev", o.Interface))
		if err != nil {
			return nil, err
		}
		err = t.step("ip", []string{"link", "set", "dev", o.Interface, "mtu", strconv.Itoa(o.MTU), "up"}, nil)
		if err != nil {
			return nil, err
		}
		err = t.step("ip", []string{"route", "add", o.Network.String(), "dev", o.Interface, "src", o.NodeIP.String()}, t.reverse("ip", "route", "del", o.Network.String(), "dev", o.Interface))
	case "darwin":
		if !regexp.MustCompile(`^utun[0-9]+$`).MatchString(o.Interface) {
			return nil, errors.New("mesh requires an owned utun interface")
		}
		err = t.step("ifconfig", []string{o.Interface, "inet", o.NodeIP.String(), o.NodeIP.String(), "netmask", "255.255.255.255", "mtu", strconv.Itoa(o.MTU), "up"}, t.reverse("ifconfig", o.Interface, "inet", o.NodeIP.String(), "-alias"))
		if err != nil {
			return nil, err
		}
		err = t.step("route", []string{"-n", "add", "-net", o.Network.String(), "-interface", o.Interface}, t.reverse("route", "-n", "delete", "-net", o.Network.String(), "-interface", o.Interface))
	default:
		return nil, errors.New("mesh server networking requires Linux or macOS")
	}
	if err != nil {
		return nil, err
	}
	return t.close, nil
}
