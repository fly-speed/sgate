package vpn

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

// ValidatePeerAdvertise checks the optional UDP4 endpoint without requiring
// the server to resolve a name that may only exist in the clients' DNS.
func ValidatePeerAdvertise(address string) error {
	if address == "" {
		return nil
	}
	invalid := errors.New("请填写有效的 IPv4 或域名和 UDP 端口（1～65535）。")
	host, port, err := net.SplitHostPort(address)
	if err != nil || strings.HasPrefix(address, "[") || !validPeerPort(port) {
		return invalid
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() && (ip.IsGlobalUnicast() || ip.IsLoopback()) {
			return nil
		}
		return invalid
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return invalid
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return invalid
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return invalid
			}
		}
	}
	return nil
}
