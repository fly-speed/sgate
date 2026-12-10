package vpn

import (
	"net/netip"
	"testing"
)

func TestMeshProbeAddressCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, remoteNetwork, remoteSubnet, field string
		ok                                       bool
	}{
		{"adjacent", "10.77.0.0/24", "10.77.0.128/26", "", true},
		{"different overall network", "10.78.0.0/24", "10.78.0.64/26", "vpn-network", false},
		{"same subnet", "10.77.0.0/24", "10.77.0.64/26", "vpn-mesh-network", false},
		{"remote contains local", "10.77.0.0/24", "10.77.0.0/25", "vpn-mesh-network", false},
		{"local contains remote", "10.77.0.0/24", "10.77.0.64/27", "vpn-mesh-network", false},
		{"missing peer info", "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := []MeshEndpointProbe{{OK: true, Stage: "tls", VPNNetwork: tc.remoteNetwork, NodeNetwork: tc.remoteSubnet, VPNIP: "10.77.0.129"}}
			CheckMeshProbeNetworks(results, netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.77.0.64/26"))
			got := results[0]
			if got.OK != tc.ok {
				t.Fatalf("unexpected result: %+v", got)
			}
			if tc.field != "" && (got.FieldErrors[tc.field] == "" || got.AddressCheck != "failed" || got.Stage != "config" || got.Error == "") {
				t.Fatalf("missing actionable conflict: %+v", got)
			}
			if tc.ok && got.AddressCheck != "passed" {
				t.Fatal(got)
			}
			if tc.name == "missing peer info" && got.AddressCheck != "unavailable" {
				t.Fatal(got)
			}
			if got.LocalVPNNetwork != "10.77.0.0/24" || got.LocalNodeNetwork != "10.77.0.64/26" {
				t.Fatal(got)
			}
		})
	}
	// Failed authentication must never gain peer address metadata or a passed check.
	failed := []MeshEndpointProbe{{Stage: "access", Error: "authentication rejected"}}
	CheckMeshProbeNetworks(failed, netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.77.0.64/26"))
	if failed[0].AddressCheck != "" || failed[0].OK || failed[0].LocalVPNNetwork != "" {
		t.Fatal(failed)
	}
}
