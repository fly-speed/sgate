package vpn

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"testing"
	"time"
)

// For the isolated namespace loss test, the external harness blocks only
// this ephemeral data socket and replies "ready" on stdin.
func TestMeshBulkBlackhole(t *testing.T) {
	if os.Getenv("SGATE_BULK_LAB") != "1" {
		t.Skip("isolated network harness required")
	}
	nodes, _, dev := meshFixture(t, 2, false, "tcp")
	link := func(i int) *overlayLink {
		m := nodes[i].mesh
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.links[nodes[1-i].cfg.Mesh.ID]
	}
	var dial int
	await(t, "primary", func() bool {
		for i := range nodes {
			l := link(i)
			if l == nil || l.interactive.Load() == nil {
				return false
			}
			if l.dialEndpoint != "" {
				dial = i
			}
		}
		return true
	})
	m := nodes[dial].mesh
	n, _ := m.s.cfg.Mesh.member(nodes[1-dial].cfg.Mesh.ID)
	a, b := link(dial), link(1-dial)
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.watchInteractive(a, n, false, true) }()
	await(t, "bound", func() bool { return a.bulk.Load() != nil && b.bulk.Load() != nil })
	old := a.bulk.Load()
	tcp := underlyingTCP(old.raw)
	fmt.Println("block", tcp.LocalAddr().(*net.TCPAddr).Port, tcp.RemoteAddr().(*net.TCPAddr).Port)
	if line, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal("harness", err)
	}
	p := ipPacket(nodes[dial].cfg.gateway().String(), nodes[1-dial].cfg.gateway().String(), 1280)
	p[6], p[7], p[9], p[32], p[33] = 0, 0, 6, 80, 16
	start := time.Now()
	dev[dial].out <- p
	var recovered time.Duration
	for i := 0; i < 8; i++ {
		time.Sleep(time.Second)
		for j := range nodes {
			small := ipPacket(nodes[j].cfg.gateway().String(), nodes[1-j].cfg.gateway().String(), 84)
			small[6], small[7] = 0, 0
			dev[j].out <- small
			receivePacket(t, dev[1-j], small)
		}
		if a != link(dial) || b != link(1-dial) {
			t.Fatal("primary changed")
		}
		if data := a.bulk.Load(); recovered == 0 && data != nil && data != old && b.bulk.Load() != nil {
			dev[dial].out <- p
			receivePacket(t, dev[1-dial], p)
			recovered = time.Since(start)
		}
	}
	if recovered == 0 {
		t.Fatal("bulk failed to recover")
	}
	t.Log("primary retained, 16/16 interactive packets, bulk recovered by", recovered)
}
