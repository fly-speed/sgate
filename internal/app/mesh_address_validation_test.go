package app

import (
	"net/netip"
	"strings"
	"testing"

	"sgate/internal/vpn"
)

func TestControllerKnownMeshAddressValidation(t *testing.T) {
	c := &controller{worker: &instance{vpn: &vpnWorker{stats: &vpn.Stats{}, health: vpnHealth{MeshNodes: []vpn.MeshSnapshot{{ID: "peer-b", Pool: "10.77.2.0/24", IP: "10.77.2.1"}}}}}}
	mesh := &vpn.MeshConfig{LocalNetwork: netip.MustParsePrefix("10.77.2.0/24"), LocalIP: netip.MustParseAddr("10.77.2.1")}
	if err := c.validateKnownMeshAddresses(mesh); err == nil || !strings.Contains(err.Error(), "peer-b") {
		t.Fatalf("expected known-owner conflict, got %v", err)
	}
	mesh.LocalNetwork = netip.MustParsePrefix("10.77.3.0/24")
	mesh.LocalIP = netip.MustParseAddr("10.77.3.1")
	if err := c.validateKnownMeshAddresses(mesh); err != nil {
		t.Fatal(err)
	}
	if err := c.validateKnownMeshAddresses(nil); err != nil {
		t.Fatal(err)
	}
}
