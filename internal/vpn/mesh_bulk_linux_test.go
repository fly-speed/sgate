package vpn

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
	standby := os.Getenv("SGATE_BULK_SPARE") == "1"
	if standby {
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.watchInteractive(a, n, true, true) }()
		await(t, "spare", func() bool { return a.spare.Load() != nil && b.spare.Load() != nil })
	}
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
	for i := 0; i < 80; i++ {
		time.Sleep(100 * time.Millisecond)
		if i%10 == 9 {
			for j := range nodes {
				small := ipPacket(nodes[j].cfg.gateway().String(), nodes[1-j].cfg.gateway().String(), 84)
				small[6], small[7] = 0, 0
				dev[j].out <- small
				receivePacket(t, dev[1-j], small)
			}
		}
		if a != link(dial) || b != link(1-dial) {
			t.Fatal("primary changed")
		}
		if data := a.bulk.Load(); recovered == 0 && data != old && (standby || data != nil && b.bulk.Load() != nil) {
			dev[dial].out <- p
			receivePacket(t, dev[1-dial], p)
			recovered = time.Since(start)
			if standby && a.activeBulk() != a.spare.Load() {
				t.Fatal("failed to use spare")
			}
		}
	}
	if recovered == 0 {
		t.Fatal("bulk failed to recover")
	}
	t.Log("primary retained, 16/16 interactive packets, bulk recovered by", recovered)
}

func TestMeshBulkDrainBoundary(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Set the receive window before the handshake. Large default windows
	// can ACK the entire test payload even though the reader is paused.
	fd, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var setErr error
	if err = fd.Control(func(v uintptr) { setErr = unix.SetsockoptInt(int(v), unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<10) }); err != nil || setErr != nil {
		t.Fatal(err, setErr)
	}
	pair := func() (*recordConnection, *net.TCPConn) {
		c, e := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		d, e := ln.AcceptTCP()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { d.Close() })
		return &recordConnection{raw: c, ctx: t.Context()}, d
	}
	a, reader := pair()
	b, _ := pair()
	l := &overlayLink{bulkCapable: true, bulkStandby: true}
	l.bulk.Store(a)
	l.spare.Store(b)
	if err := a.raw.(*net.TCPConn).SetWriteBuffer(512 << 10); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 192<<10)
	a.raw.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := a.raw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, busy := meshTCPProgress(a, time.Now()); !busy {
		t.Fatal("expected outstanding data")
	}
	m := &meshBulkMove{a, b, time.Now(), "test"}
	if l.drainBulk(m, false) || l.activeBulk() != a {
		t.Fatal("undrained switch")
	}
	reader.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(payload) > 0 {
		n, e := reader.Read(payload)
		if e != nil {
			t.Fatal(e)
		}
		payload = payload[n:]
	}
	if !l.drainBulk(m, false) || l.activeBulk() != b {
		t.Fatal("no switch after ACK")
	}
}
