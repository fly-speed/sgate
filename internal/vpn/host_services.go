package vpn

import (
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// HostServices restricts VPN TCP/UDP INPUT to selected sources and ports.
// Other protocols retain the administrator's existing policy. Node IDs resolve to host IPs, never pools.
type HostServices struct {
	Enabled        bool
	Sources, Ports string
}
type hostServicePort struct{ protocol, port string }

func hostServiceTokens(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}
func ValidateHostServiceSources(value string) error {
	rows := hostServiceTokens(value)
	if len(rows) > 32 {
		return fmt.Errorf("来源最多 32 项")
	}
	for _, s := range rows {
		if s == "*" {
			if len(rows) != 1 {
				return fmt.Errorf("* 不能与其它来源混用")
			}
			continue
		}
		if ip, e := netip.ParseAddr(s); e == nil {
			if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
				return fmt.Errorf("来源必须为有效 IPv4")
			}
			continue
		}
		if p, e := netip.ParsePrefix(s); e == nil {
			if !p.Addr().Is4() || p != p.Masked() {
				return fmt.Errorf("来源网段必须为规范 IPv4 CIDR")
			}
			continue
		}
		if strings.Contains(s, "/") || (strings.Count(s, ".") == 3 && strings.Trim(s, "0123456789.") == "") {
			return fmt.Errorf("来源 IPv4/CIDR 无效")
		}
		if !meshProbeIdentity.MatchString(s) || len(s) > 253 {
			return fmt.Errorf("来源使用节点 ID、IPv4、CIDR 或单独的 *")
		}
	}
	return nil
}
func parseHostServicePorts(value string) ([]hostServicePort, error) {
	rows := hostServiceTokens(value)
	var out []hostServicePort
	if len(rows) > 32 {
		return nil, fmt.Errorf("端口最多 32 项")
	}
	for _, s := range rows {
		proto, ports, ok := strings.Cut(s, ":")
		if !ok || (proto != "tcp" && proto != "udp") {
			return nil, fmt.Errorf("端口格式为 tcp:8000、udp:53 或 tcp:8000-8010")
		}
		bounds := strings.Split(ports, "-")
		if len(bounds) > 2 {
			return nil, fmt.Errorf("端口范围无效")
		}
		a, e := strconv.Atoi(bounds[0])
		if e != nil || a < 1 || a > 65535 {
			return nil, fmt.Errorf("端口范围为 1～65535")
		}
		b := a
		if len(bounds) == 2 {
			b, e = strconv.Atoi(bounds[1])
			if e != nil || b < a || b > 65535 {
				return nil, fmt.Errorf("端口范围无效")
			}
		}
		port := strconv.Itoa(a)
		if b != a {
			port += ":" + strconv.Itoa(b)
		}
		out = append(out, hostServicePort{proto, port})
	}
	return out, nil
}
func ValidateHostServicePorts(value string) error { _, e := parseHostServicePorts(value); return e }
func (p HostServices) validate(network netip.Prefix, manage bool, mesh bool) error {
	if e := ValidateHostServiceSources(p.Sources); e != nil {
		return invalidFields(e.Error(), "vpn-host-services-sources")
	}
	if e := ValidateHostServicePorts(p.Ports); e != nil {
		return invalidFields(e.Error(), "vpn-host-services-ports")
	}
	if !p.Enabled {
		return nil
	}
	if runtime.GOOS != "linux" {
		return invalidFields("本机服务防火墙管理目前仅支持 Linux。", "vpn-host-services-enabled")
	}
	if !manage {
		return invalidFields("请开启自动网络管理后再启用本机服务放行。", "vpn-host-services-enabled", "vpn-manage-network")
	}
	if len(hostServiceTokens(p.Sources)) == 0 {
		return invalidFields("请填写允许的来源节点、VPN IP/网段，或 *。", "vpn-host-services-sources")
	}
	if len(hostServiceTokens(p.Ports)) == 0 {
		return invalidFields("请填写允许访问的 TCP/UDP 端口。", "vpn-host-services-ports")
	}
	for _, s := range hostServiceTokens(p.Sources) {
		if s == "*" {
			continue
		}
		if ip, e := netip.ParseAddr(s); e == nil {
			if !network.Contains(ip) {
				return invalidFields("来源 VPN IP 必须位于 vpn-network 内。", "vpn-host-services-sources", "vpn-network")
			}
			continue
		}
		if prefix, e := netip.ParsePrefix(s); e == nil {
			if prefix.Bits() < network.Bits() || !network.Contains(prefix.Addr()) {
				return invalidFields("来源网段必须位于 vpn-network 内。", "vpn-host-services-sources", "vpn-network")
			}
			continue
		}
		if !mesh {
			return invalidFields("按节点 ID 限制来源需要启用组网；也可填写 VPN IP。", "vpn-host-services-sources", "vpn-mesh-enabled")
		}
	}
	return nil
}
func (p HostServices) sources(network netip.Prefix, nodes []MeshSnapshot) []string {
	seen := map[string]bool{}
	for _, s := range hostServiceTokens(p.Sources) {
		if s == "*" {
			seen[network.String()] = true
			continue
		}
		if ip, e := netip.ParseAddr(s); e == nil {
			if network.Contains(ip) {
				seen[ip.String()+"/32"] = true
			}
			continue
		}
		if prefix, e := netip.ParsePrefix(s); e == nil {
			if prefix.Bits() >= network.Bits() && network.Contains(prefix.Addr()) {
				seen[prefix.String()] = true
			}
			continue
		}
		for _, n := range nodes {
			if n.ID == s && n.Online {
				if ip, e := netip.ParseAddr(n.IP); e == nil && network.Contains(ip) {
					seen[ip.String()+"/32"] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
