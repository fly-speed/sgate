package vpn

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestHostServiceSelectors(t *testing.T) {
	network := netip.MustParsePrefix("10.77.0.0/16")
	p := HostServices{Sources: "server-b,10.77.9.2,10.77.8.0/24,unknown"}
	nodes := []MeshSnapshot{{ID: "server-b", IP: "10.77.2.1", Pool: "10.77.2.0/24", Online: true}, {ID: "unknown", IP: "192.0.2.1", Online: true}}
	want := []string{"10.77.2.1/32", "10.77.8.0/24", "10.77.9.2/32"}
	if got := p.sources(network, nodes); !reflect.DeepEqual(got, want) {
		t.Fatalf("sources %v", got)
	}
	nodes[0].Online = false
	if len(p.sources(network, nodes)) != 2 {
		t.Fatal("offline identity still allowed")
	}
	nodes[0].Online = true
	nodes[0].IP = "10.77.12.1"
	if p.sources(network, nodes)[0] != "10.77.12.1/32" {
		t.Fatal("new signed address not followed")
	}
	if got := (HostServices{Sources: "*"}).sources(network, nil); !reflect.DeepEqual(got, []string{network.String()}) {
		t.Fatal(got)
	}
}
func TestHostServicePortAndSourceValidation(t *testing.T) {
	for _, s := range []string{"tcp:0", "tcp:65536", "all:8000", "8000", "tcp:2-1", "udp:53;ACCEPT", "tcp:1:2", "tcp:8000\n-j DROP"} {
		if ValidateHostServicePorts(s) == nil {
			t.Errorf("accepted ports %q", s)
		}
	}
	for _, s := range []string{"*,server-b", "::1", "10.77.1.1/24", "--jump", "server-b;ACCEPT"} {
		if ValidateHostServiceSources(s) == nil {
			t.Errorf("accepted sources %q", s)
		}
	}
	ports, e := parseHostServicePorts("tcp:8000, udp:53,tcp:8001-8010")
	if e != nil || len(ports) != 3 || ports[2].port != "8001:8010" {
		t.Fatalf("%v %v", ports, e)
	}
	if ValidateHostServicePorts("") != nil || ValidateHostServiceSources("") != nil {
		t.Fatal("individual empty drafts must save")
	}
}
