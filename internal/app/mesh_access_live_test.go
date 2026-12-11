package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sgate/internal/vpn"
)

func meshAccessController(t *testing.T) (*controller, string, *vpn.Prepared) {
	t.Helper()
	c := newController(t, "server", "master_service = 127.0.0.1:0\ntarget = 127.0.0.1:9\n")
	base, err := filepath.Abs("../../samples/mesh-default")
	if err != nil {
		t.Fatal(err)
	}
	members := filepath.Join(t.TempDir(), "members.json")
	path := filepath.Join(t.TempDir(), "grants.json")
	os.WriteFile(members, []byte("[]"), 0600)
	os.WriteFile(path, []byte("[]"), 0600)
	values := map[string]string{"vpn-mode": "both", "vpn-quic-listen": "", "vpn-peer-listen": "", "vpn-udp-listen": "127.0.0.1:0", "vpn-manage-network": "false", "vpn-network": "10.77.0.0/16", "vpn-mesh-enabled": "true", "vpn-mesh-node-id": "server-a", "vpn-mesh-network": "10.77.1.0/24", "vpn-mesh-listen": "127.0.0.1:0", "vpn-mesh-members-file": members, "vpn-mesh-access-file": path, "vpn-mesh-ca": filepath.Join(base, "mesh-ca.pem"), "vpn-mesh-cert": filepath.Join(base, "server-a.pem"), "vpn-mesh-key": filepath.Join(base, "server-a.key")}
	for key, value := range values {
		setConfig(t, c, key, value)
	}
	prepared, err := c.prepareSavedVPN()
	if err != nil {
		t.Fatal(err)
	}
	c.current.vpn = prepared
	return c, path, prepared
}
func TestMeshAccessControllerSaveWithoutRestartAndPreservesPendingSettings(t *testing.T) {
	for _, starting := range []bool{false, true} {
		t.Run(map[bool]string{false: "listening", true: "starting"}[starting], func(t *testing.T) {
			c, path, prepared := meshAccessController(t)
			release := make(chan struct{})
			opened := make(chan struct{})
			c.worker.startVPNWithDevice(c.ctx, prepared, func(string) (vpnDevice, error) {
				close(opened)
				if starting {
					<-release
				}
				return &vpnTestDevice{done: make(chan struct{})}, nil
			})
			<-opened
			worker := c.worker.vpn
			if !starting {
				deadline := time.Now().Add(3 * time.Second)
				for worker.snapshot().State == "starting" && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
				if worker.snapshot().State != "listening" {
					t.Fatal(worker.snapshot())
				}
			}
			before := worker.snapshot().Generation
			data := []byte(`[{"id":"server-d","ip":"127.0.0.1","key":"` + strings.Repeat("a1", 32) + `"}]`)
			live, err := c.saveMeshAccess(path, data, func() error { return os.WriteFile(path, data, 0600) })
			if err != nil || !live {
				t.Fatal("live save", live, err)
			}
			if starting {
				close(release)
				deadline := time.Now().Add(3 * time.Second)
				for worker.snapshot().State == "starting" && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
			}
			if worker.snapshot().State != "listening" || worker.snapshot().Generation != before || c.worker.vpn != worker {
				t.Fatal("VPN was restarted")
			}
			found := false
			for _, n := range worker.snapshot().MeshNodes {
				found = found || n.ID == "server-d"
			}
			if !found {
				t.Fatal("new passive identity not published")
			}
			if pending, _, err := c.vpnRestartPending(); err != nil || pending {
				t.Fatal("grant save falsely requires VPN restart", pending, err)
			}
			previous := c.current.vpn
			failed := []byte("[]")
			live, err = c.saveMeshAccess(path, failed, func() error { return errors.New("disk failure") })
			raw, _ := os.ReadFile(path)
			if err == nil || live || c.current.vpn != previous || string(raw) != string(data) {
				t.Fatal("failed file save changed runtime or disk")
			}
			draft := filepath.Join(t.TempDir(), "draft.json")
			live, err = c.saveMeshAccess(draft, failed, func() error { return os.WriteFile(draft, failed, 0600) })
			if err != nil || live || c.current.vpn != previous {
				t.Fatal("draft replaced active policy")
			}
			setConfig(t, c, "vpn-mtu", "1300")
			live, err = c.saveMeshAccess(path, failed, func() error { return os.WriteFile(path, failed, 0600) })
			if err != nil || !live || c.current.vpn.Config.MTU != prepared.Config.MTU {
				t.Fatal("grant save applied another pending field", err)
			}
			if pending, _, err := c.vpnRestartPending(); err != nil || !pending {
				t.Fatal("grant save hid pending MTU change", pending, err)
			}
		})
	}
}
