package vpn

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestMeshEndpointProbesAllTransportsWithoutReplacingSessions(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			nodes, _, _ := meshFixtureWithSetup(t, 2, false, dynamicMeshSetup(t, false), wire)
			for _, direction := range [][2]int{{0, 1}, {1, 0}} {
				from, to := nodes[direction[0]], nodes[direction[1]]
				target, _ := from.cfg.Mesh.member(to.cfg.Mesh.ID)
				before, _ := from.mesh.route(target.ID)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				got := ProbeMeshEndpoints(ctx, target.ID, target.endpoints(), from.cfg.Mesh.TLS, target.Key)
				cancel()
				if len(got) != 1 || !got[0].OK {
					t.Fatalf("%s -> %s probe: %+v", from.cfg.Mesh.ID, target.ID, got)
				}
				if got[0].VPNIP != to.cfg.gateway().String() || got[0].NodeNetwork != to.cfg.Mesh.local().Pool.String() || got[0].VPNNetwork != to.cfg.Network.String() || got[0].InfoError != "" {
					t.Fatalf("missing or wrong authenticated peer addresses: %+v", got)
				}
				after, ok := from.mesh.route(target.ID)
				if !ok || before.link != after.link {
					t.Fatal("probe replaced active mesh connection")
				}
			}
		})
	}
}
func TestMeshEndpointProbeRejectsWrongIdentityAndCancellation(t *testing.T) {
	nodes, _, _ := meshFixture(t, 2, false, "tcp")
	target, _ := nodes[0].cfg.Mesh.member(nodes[1].cfg.Mesh.ID)
	got := ProbeMeshEndpoints(context.Background(), "wrong-node.test", target.endpoints(), nodes[0].cfg.Mesh.TLS, target.Key)
	if got[0].OK || got[0].Stage != "tls" {
		t.Fatal("wrong certificate identity accepted", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got = ProbeMeshEndpoints(ctx, target.ID, target.endpoints(), nodes[0].cfg.Mesh.TLS, target.Key)
	if got[0].OK {
		t.Fatal("canceled probe succeeded")
	}
	for _, endpoint := range []string{"udp://127.0.0.1:0", "tcp://host.invalid:8447", "http://127.0.0.1:80", "wss://127.0.0.1:8447/admin", "quic://127.0.0.1:8447\nignored"} {
		if ValidateMeshProbeTargets(target.ID, []string{endpoint}) == nil {
			t.Fatal("invalid endpoint accepted", endpoint)
		}
	}
}

func TestMeshEndpointProbeHonorsUDPDeadline(t *testing.T) {
	nodes, _, _ := meshFixture(t, 2, false, "tcp")
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	started := time.Now()
	got := ProbeMeshEndpoints(ctx, nodes[1].cfg.Mesh.ID, []string{"udp://" + socket.LocalAddr().String()}, nodes[0].cfg.Mesh.TLS)
	if got[0].OK || got[0].Error == "" || time.Since(started) > time.Second {
		t.Fatal("UDP handshake ignored deadline", got)
	}
}

func TestMeshEndpointProbeDynamicAddresses(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			nodes, _, _ := meshFixtureWithSetup(t, 2, false, dynamicMeshSetup(t, false), wire)
			to := nodes[1]
			target, _ := nodes[0].cfg.Mesh.member(to.cfg.Mesh.ID)
			got := ProbeMeshEndpoints(context.Background(), target.ID, target.endpoints(), nodes[0].cfg.Mesh.TLS, target.Key)
			if len(got) != 1 || !got[0].OK || got[0].InfoError != "" || got[0].VPNIP != to.cfg.gateway().String() || got[0].NodeNetwork != to.cfg.Mesh.LocalNetwork.String() {
				t.Fatal(got)
			}
		})
	}
}
func TestMeshProbeInfoRejectsUntrustedAddressValues(t *testing.T) {
	valid := meshProbeInfo{Version: 1, ID: "node-b", VPNIP: "10.77.2.1", NodeNetwork: "10.77.2.0/24", VPNNetwork: "10.77.0.0/16"}
	for _, change := range []func(*meshProbeInfo){
		func(i *meshProbeInfo) { i.ID = "wrong-node" }, func(i *meshProbeInfo) { i.VPNIP = "10.78.2.1" },
		func(i *meshProbeInfo) { i.VPNIP = "10.77.3.1" }, func(i *meshProbeInfo) { i.NodeNetwork = "10.77.2.1/24" },
		func(i *meshProbeInfo) { i.VPNNetwork = "0.0.0.0/0" }, func(i *meshProbeInfo) { i.Version = 99 },
	} {
		info := valid
		change(&info)
		result := MeshEndpointProbe{OK: true, VPNIP: "old-value"}
		applyMeshProbeInfo(&result, "node-b", info, nil)
		if !result.OK || result.VPNIP != "" || result.NodeNetwork != "" || result.VPNNetwork != "" || result.InfoError == "" {
			t.Fatal("unverified values exposed", info, result)
		}
	}
}

func TestMeshProbeOldQUICPeerKeepsReachabilityWithoutInventingAddresses(t *testing.T) {
	nodes, _, _ := meshFixture(t, 2, false, "tcp")
	credentials := nodes[1].cfg.Mesh.TLS.Clone()
	credentials.NextProtos = []string{meshProtocol}
	credentials.ClientAuth = tls.RequireAndVerifyClientCert
	listener, err := listenOverlay("127.0.0.1:0", credentials, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept(ctx)
		if e == nil {
			select {
			case <-ctx.Done():
			case <-conn.Context().Done():
			}
			conn.CloseWithError(0, "old peer")
		}
	}()
	got := ProbeMeshEndpoints(ctx, nodes[1].cfg.Mesh.ID, []string{"quic://" + listener.Addr().String()}, nodes[0].cfg.Mesh.TLS)
	cancel()
	<-done
	if len(got) != 1 || !got[0].OK || got[0].InfoError == "" || got[0].VPNIP != "" || got[0].NodeNetwork != "" || got[0].VPNNetwork != "" {
		t.Fatal(got)
	}
}
