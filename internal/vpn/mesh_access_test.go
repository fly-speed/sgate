package vpn

import (
	"context"
	"fmt"
	"github.com/quic-go/quic-go"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func accessFixture(t *testing.T, wire string) ([]*Server, []Config, []*memoryDevice) {
	return meshFixtureWithSetup(t, 2, false, func(nodes []*Server) {
		for i, node := range nodes {
			node.cfg.Mesh.access = &meshAccessPolicy{grants: map[string]MeshAccessGrant{}}
			for j := range node.cfg.Mesh.Members {
				if j == i {
					continue
				}
				key := fmt.Sprintf("%064x", i*10+j+1)
				node.cfg.Mesh.access.grants[nodes[j].cfg.Mesh.ID] = MeshAccessGrant{ID: nodes[j].cfg.Mesh.ID, IP: "127.0.0.1", Key: key}
				nodes[j].cfg.Mesh.Members[i].Key = key
			}
		}
	}, wire)
}
func TestMeshAccessAllTransports(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		t.Run(wire, func(t *testing.T) {
			nodes, _, devices := accessFixture(t, wire)
			for _, pair := range [][2]int{{0, 1}, {1, 0}} {
				from, to := nodes[pair[0]], nodes[pair[1]]
				member, _ := from.cfg.Mesh.member(to.cfg.Mesh.ID)
				result := ProbeMeshEndpoints(context.Background(), member.ID, member.endpoints(), from.cfg.Mesh.TLS, member.Key)
				if !result[0].OK || result[0].VPNIP == "" {
					t.Fatal("authenticated probe", result)
				}
				bad := ProbeMeshEndpoints(context.Background(), member.ID, member.endpoints(), from.cfg.Mesh.TLS, strings.Repeat("ab", 32))
				if bad[0].OK || bad[0].VPNIP != "" || bad[0].Stage != "access" {
					t.Fatal("incorrect KEY accepted", bad)
				}
			}
			p := ipPacket(nodes[0].cfg.gateway().String(), nodes[1].cfg.gateway().String(), 100)
			devices[0].out <- p
			receivePacket(t, devices[1], p)
		})
	}
}
func TestMeshAccessSourceAndProofValidation(t *testing.T) {
	key := strings.Repeat("a1", 32)
	m := &MeshConfig{access: &meshAccessPolicy{grants: map[string]MeshAccessGrant{"node-a": {ID: "node-a", IP: "192.0.2.1", Key: key}}}}
	if _, e := m.accessGrant("node-a", &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8}); e == nil {
		t.Fatal("wrong source accepted")
	}
	proof := meshAccessProof(key, "mesh-session", "a", "b", "nonce-one")
	if !verifyMeshAccessProof(key, "mesh-session", "a", "b", "nonce-one", proof) || verifyMeshAccessProof(key, "mesh-session", "a", "b", "nonce-two", proof) || verifyMeshAccessProof(key, "mesh-session", "b", "a", "nonce-one", proof) {
		t.Fatal("proof replay/identity binding")
	}
}

func TestMeshAccessFileValidationAndReloadFingerprint(t *testing.T) {
	key := strings.Repeat("a1", 32)
	valid := `[{"id":"node-a","ip":"192.0.2.1","key":"` + key + `"}]`
	for _, bad := range []string{`null`, `{}`, valid + ` []`, strings.Replace(valid, "192.0.2.1", "0.0.0.0", 1), strings.Replace(valid, key, "short", 1), strings.Replace(valid, "}]", `},{"id":"node-b","ip":"192.0.2.2","key":"`+strings.ToUpper(key)+`"}]`, 1)} {
		if _, e := DecodeMeshAccess([]byte(bad)); e == nil {
			t.Fatal("invalid access accepted")
		}
	}
	path := filepath.Join(t.TempDir(), "access.json")
	m := &MeshConfig{ID: "self", Members: []MeshMember{{ID: "peer", Key: key}}}
	p := &Prepared{Config: Config{Mesh: m}}
	if e := os.WriteFile(path, []byte(valid), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.LoadAccess(path); e != nil {
		t.Fatal(e)
	}
	before := p.serverFingerprint()
	if e := os.WriteFile(path, []byte("[]"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.LoadAccess(path); e != nil {
		t.Fatal(e)
	}
	if p.serverFingerprint() == before {
		t.Fatal("revocation must restart existing sessions")
	}
	if _, e := m.accessGrant("node-a", &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}); e == nil {
		t.Fatal("revocation ignored")
	}
	m.Members[0].Key = ""
	if e := m.LoadAccess(path); e == nil {
		t.Fatal("missing outbound key accepted")
	}
}

type meshAuthTestConn struct {
	connection
	address net.Addr
}

func (c meshAuthTestConn) RemoteAddr() net.Addr { return c.address }

type meshAuthTestStream struct{ net.Conn }

func (c meshAuthTestStream) CancelRead(quic.StreamErrorCode) {}

func TestMeshSessionRejectsBadGrantsAndDowngrade(t *testing.T) {
	for _, kind := range []string{"valid", "wrong-key", "wrong-return-key", "wrong-ip", "unknown-id", "missing-policy", "downgrade"} {
		t.Run(kind, func(t *testing.T) {
			keyA, keyB := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
			a := &MeshConfig{ID: "a", access: &meshAccessPolicy{grants: map[string]MeshAccessGrant{"b": {ID: "b", IP: "192.0.2.2", Key: keyA}}}}
			b := &MeshConfig{ID: "b", access: &meshAccessPolicy{grants: map[string]MeshAccessGrant{"a": {ID: "a", IP: "192.0.2.1", Key: keyB}}}}
			memberA, memberB := MeshMember{ID: "b", Key: keyB}, MeshMember{ID: "a", Key: keyA}
			helloA, helloB := meshHello{Access: true, Nonce: meshNonce()}, meshHello{Access: true, Nonce: meshNonce()}
			switch kind {
			case "wrong-key":
				memberA.Key = keyA
			case "wrong-return-key":
				memberB.Key = keyB
			case "wrong-ip":
				b.access.grants["a"] = MeshAccessGrant{ID: "a", IP: "192.0.2.99", Key: keyB}
			case "unknown-id":
				delete(b.access.grants, "a")
			case "missing-policy":
				b.access = nil
			case "downgrade":
				helloB.Access = false
			}
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			left.SetDeadline(time.Now().Add(time.Second))
			right.SetDeadline(time.Now().Add(time.Second))
			done := make(chan error, 1)
			go func() {
				done <- a.authenticateMesh(&meshConnection{connection: meshAuthTestConn{address: &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 1}}}, meshAuthTestStream{left}, memberA, helloA, helloB)
			}()
			errB := b.authenticateMesh(&meshConnection{connection: meshAuthTestConn{address: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}}}, meshAuthTestStream{right}, memberB, helloB, helloA)
			right.Close()
			errA := <-done
			if kind == "valid" && (errA != nil || errB != nil) {
				t.Fatal(errA, errB)
			}
			if kind != "valid" && errA == nil && errB == nil {
				t.Fatal("invalid session accepted")
			}
		})
	}
}
