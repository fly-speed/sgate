package vpn

import (
	"errors"
	"net/netip"
	"testing"
)

func TestValidateKnownMeshAddresses(t *testing.T) {
	mesh := &MeshConfig{LocalNetwork: netip.MustParsePrefix("10.77.2.0/24"), LocalIP: netip.MustParseAddr("10.77.2.1")}
	for _, tc := range []struct {
		name, pool, ip string
		self, conflict bool
	}{
		{"adjacent", "10.77.1.0/24", "10.77.1.1", false, false},
		{"same subnet", "10.77.2.0/24", "10.77.2.1", false, true},
		{"containing subnet", "10.77.0.0/16", "10.77.0.1", false, true},
		{"contained subnet", "10.77.2.64/26", "10.77.2.65", false, true},
		{"known IP without prefix", "", "10.77.2.9", false, true},
		{"unknown address", "", "", false, false},
		{"self", "10.77.2.0/24", "10.77.2.1", true, false},
		{"IPv6 peer", "2001:db8::/64", "2001:db8::1", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateKnownMeshAddresses(mesh, []MeshSnapshot{{ID: "peer-b", Pool: tc.pool, IP: tc.ip, Self: tc.self}})
			if (err != nil) != tc.conflict {
				t.Fatalf("unexpected result %v", err)
			}
			if tc.conflict {
				var v *ValidationError
				if !errors.As(err, &v) || len(v.Fields) != 2 || v.Fields[0] != "vpn-mesh-network" || v.Fields[1] != "vpn-mesh-ip" {
					t.Fatalf("missing field location: %v", err)
				}
			}
		})
	}
	if err := ValidateKnownMeshAddresses(nil, nil); err != nil {
		t.Fatal(err)
	}
}
