package app

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"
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
	result, err := c.testMeshEndpoints(context.Background(), "server-b", []string{"wss://" + listener.Addr().String() + "/mesh"}, map[string]string{"vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-a.pem"), "vpn-mesh-key": filepath.Join(base, "server-a.key")})
	if err != nil || len(result) != 1 || !result[0].OK {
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
