package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sgate/internal/vpn"
)

func TestMeshProbeUsesDormantDraftCertificatesWithoutSaving(t *testing.T) {
	c := newController(t, "server", "master_service = 127.0.0.1:0\ntarget = 127.0.0.1:9\n")
	base, err := filepath.Abs("../../samples/mesh-default")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(base, "server-b.pem"), filepath.Join(base, "server-b.key"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		conn.(*tls.Conn).Handshake()
	}()
	before, _ := os.ReadFile(c.path)
	result, err := c.testMeshEndpoints(context.Background(), "server-b", []string{"wss://" + listener.Addr().String() + "/mesh"}, map[string]string{"vpn-network": "10.77.0.0/24", "vpn-mesh-network": "10.77.0.64/26", "vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-a.pem"), "vpn-mesh-key": filepath.Join(base, "server-a.key")})
	if err != nil || len(result) != 1 || result[0].OK || result[0].AddressCheck != "unavailable" {
		t.Fatal(result, err)
	}
	if result[0].VPNIP != "" || result[0].InfoError == "" {
		t.Fatal("old TLS endpoint invented address metadata", result)
	}
	<-done
	after, _ := os.ReadFile(c.path)
	if string(before) != string(after) {
		t.Fatal("probe modified dormant configuration")
	}
	if c.current.vpn != nil {
		t.Fatal("probe started or prepared a VPN session")
	}
}

func TestMeshProbeChecksDraftAddressesAndCommandLineOverrides(t *testing.T) {
	c := newController(t, "server", "master_service = 127.0.0.1:0\ntarget = 127.0.0.1:9\nvpn-network = 10.77.0.0/24\nvpn-mesh-network = 10.77.0.64/26\n")
	base, err := filepath.Abs("../../samples/mesh-default")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(base, "server-b.pem"), filepath.Join(base, "server-b.key"))
	if err != nil {
		t.Fatal(err)
	}
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"version": 1, "id": "server-b", "vpn_ip": "10.77.0.129", "node_network": "10.77.0.128/26", "vpn_network": "10.77.0.0/24"})
	}))
	peer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}
	peer.StartTLS()
	defer peer.Close()
	before, _ := os.ReadFile(c.path)
	for _, tc := range []struct{ name, network, subnet, field string }{
		{"compatible", "10.77.0.0/24", "10.77.0.64/26", ""},
		{"draft mismatch", "10.78.0.0/24", "10.78.0.64/26", "vpn-network"},
		{"draft overlap", "10.77.0.0/24", "10.77.0.128/26", "vpn-mesh-network"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]string{"vpn-network": tc.network, "vpn-mesh-network": tc.subnet, "vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-a.pem"), "vpn-mesh-key": filepath.Join(base, "server-a.key")}
			results, err := c.testMeshEndpoints(context.Background(), "server-b", []string{"tcp://" + peer.Listener.Addr().String()}, fields)
			if err != nil || len(results) != 1 {
				t.Fatal(results, err)
			}
			if tc.field == "" {
				if !results[0].OK || results[0].AddressCheck != "passed" {
					t.Fatal(results)
				}
			} else if results[0].OK || results[0].FieldErrors[tc.field] == "" {
				t.Fatal(results)
			}
		})
	}

	for _, tc := range []struct{ field, value string }{
		{"vpn-network", "10.77.0.1/24"},
		{"vpn-network", "2001:db8::/64"},
		{"vpn-mesh-network", "10.78.0.64/26"},
		{"vpn-mesh-network", "10.77.0.65/26"},
	} {
		fields := map[string]string{"vpn-network": "10.77.0.0/24", "vpn-mesh-network": "10.77.0.64/26"}
		fields[tc.field] = tc.value
		_, err := c.testMeshEndpoints(context.Background(), "server-b", []string{"tcp://" + peer.Listener.Addr().String()}, fields)
		var invalid *vpn.ValidationError
		if !errors.As(err, &invalid) {
			t.Fatalf("invalid %s did not locate a field: %v", tc.field, err)
		}
		found := false
		for _, field := range invalid.Fields {
			found = found || field == tc.field
		}
		if !found {
			t.Fatal(invalid.Fields)
		}
	}
	t.Run("legacy local pool", func(t *testing.T) {
		legacy := newController(t, "server", "master_service = 127.0.0.1:0\ntarget = 127.0.0.1:9\nvpn-network = 10.77.0.0/24\nvpn-mesh-node-id = server-a\nvpn-mesh-members-file = members.json\n")
		if err := os.WriteFile(filepath.Join(filepath.Dir(legacy.path), "members.json"), []byte(`[{"id":"server-a","ip":"10.77.0.1","pool":"10.77.0.64/26","endpoint":"127.0.0.1:8447"}]`), 0600); err != nil {
			t.Fatal(err)
		}
		fields := map[string]string{"vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-a.pem"), "vpn-mesh-key": filepath.Join(base, "server-a.key")}
		result, err := legacy.testMeshEndpoints(context.Background(), "server-b", []string{"tcp://" + peer.Listener.Addr().String()}, fields)
		if err != nil || len(result) != 1 || !result[0].OK || result[0].LocalNodeNetwork != "10.77.0.64/26" {
			t.Fatal(result, err)
		}
	})
	c.args = append(c.args, "-vpn-network=10.77.0.0/24")
	c.overrides = append(c.overrides, "vpn-network")
	fields := map[string]string{"vpn-network": "10.78.0.0/24", "vpn-mesh-network": "10.77.0.64/26", "vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-a.pem"), "vpn-mesh-key": filepath.Join(base, "server-a.key")}
	results, err := c.testMeshEndpoints(context.Background(), "server-b", []string{"tcp://" + peer.Listener.Addr().String()}, fields)
	if err != nil || len(results) != 1 || !results[0].OK || results[0].LocalVPNNetwork != "10.77.0.0/24" {
		t.Fatal(results, err)
	}
	after, _ := os.ReadFile(c.path)
	if string(before) != string(after) || c.current.vpn != nil {
		t.Fatal("probe changed configuration or started VPN")
	}
}
