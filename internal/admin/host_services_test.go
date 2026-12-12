package admin

import "testing"

func TestHostServiceParametersSaveIndependently(t *testing.T) {
	for key, value := range map[string]string{"vpn-host-services-enabled": "true", "vpn-host-services-sources": "server-b,10.77.2.1", "vpn-host-services-ports": "tcp:8000,udp:53"} {
		if e := validateConfigEdit(key, value); e != nil {
			t.Fatalf("%s: %v", key, e)
		}
	}
	if validateConfigEdit("vpn-host-services-ports", "tcp:0") == nil || validateConfigEdit("vpn-host-services-sources", "--jump") == nil {
		t.Fatal("invalid policy accepted")
	}
	for _, role := range []string{"client", "server"} {
		options := argumentOptions(role)
		_, ok := options["vpn-host-services-enabled"]
		if ok != (role == "server") {
			t.Fatal(role)
		}
	}
}
