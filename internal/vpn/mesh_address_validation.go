package vpn

import (
	"fmt"
	"net/netip"
)

// ValidateKnownMeshAddresses checks a candidate against authenticated ownership
// already learned by the running node. Unknown peers are still checked at handshake.
func ValidateKnownMeshAddresses(mesh *MeshConfig, known []MeshSnapshot) error {
	if mesh == nil || !mesh.LocalNetwork.IsValid() {
		return nil
	}
	pool, ip := mesh.LocalNetwork, mesh.LocalIP
	for _, peer := range known {
		if peer.Self {
			continue
		}
		remote, err := netip.ParsePrefix(peer.Pool)
		remoteIP, ipErr := netip.ParseAddr(peer.IP)
		overlap := err == nil && remote.Addr().Is4() && pool.Overlaps(remote)
		sameIP := ip.IsValid() && ipErr == nil && ip == remoteIP
		if overlap || sameIP || (ipErr == nil && pool.Contains(remoteIP)) || (err == nil && ip.IsValid() && remote.Contains(ip)) {
			return &ValidationError{Fields: []string{"vpn-mesh-network", "vpn-mesh-ip"}, Message: fmt.Sprintf("本节点地址与已知节点 %s 冲突（网段 %s，VPN IP %s）；请调整 vpn-mesh-network 和 vpn-mesh-ip。", peer.ID, peer.Pool, peer.IP)}
		}
	}
	return nil
}
