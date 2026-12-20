package vpn

import (
	"testing"
	"time"
)

func TestMeshInteractiveIsolation(t *testing.T) {
	servers, _, devices := meshFixture(t, 2, false, "tcp")
	link := func(i int) *overlayLink {
		m := servers[i].mesh
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.links[servers[1-i].cfg.Mesh.ID]
	}
	await(t, "two authenticated interactive sockets", func() bool {
		for i := range servers {
			l := link(i)
			if l == nil || l.interactive.Load() == nil {
				return false
			}
		}
		return true
	})
	for i := range servers {
		l := link(i)
		c := l.conn.(*recordConnection)
		p := ipPacket(servers[i].cfg.gateway().String(), servers[1-i].cfg.gateway().String(), 84)
		p[6], p[7] = 0, 0
		func() {
			c.writeMu.Lock()
			defer c.writeMu.Unlock()
			devices[i].out <- p
			select {
			case got := <-devices[1-i].in:
				if string(got) != string(p) {
					t.Fatal("payload")
				}
			case <-time.After(time.Second):
				t.Fatal("blocked by primary writer")
			}
		}()
		if link(i) != l {
			t.Fatal("changed route")
		}
	}
}
func TestMeshInteractiveClassification(t *testing.T) {
	s := meshInteractive{queue: make(chan *overlayPacket, 24), flows: make(map[meshFlowKey]uint8)}
	p := &overlayPacket{n: 60}
	p.data[0], p.data[9], p.data[33] = 0x45, 6, 2
	if !s.offer(p) {
		t.Fatal("SYN")
	}
	p.data[33] = 16
	if !s.offer(p) {
		t.Fatal("first request")
	}
	p.n = 1280
	if s.offer(p) {
		t.Fatal("bulk")
	}
	p.n = 50
	if s.offer(p) {
		t.Fatal("bulk tail")
	}
	p.data[9] = 1
	if !s.offer(p) {
		t.Fatal("echo")
	}
	p.data[6] = 32
	if s.offer(p) {
		t.Fatal("fragment")
	}
}

func TestMeshInteractiveFallback(t *testing.T) {
	s := meshInteractive{queue: make(chan *overlayPacket, 1), flows: make(map[meshFlowKey]uint8)}
	p := &overlayPacket{n: 60}
	p.data[0], p.data[9], p.data[33] = 0x45, 6, 2
	if !s.offer(p) {
		t.Fatal("SYN")
	}
	p.data[33] = 16
	if s.offer(p) {
		t.Fatal("full queue must fall back")
	}
	<-s.queue
	if s.offer(p) {
		t.Fatal("flow returned after fallback")
	}
	p.data[9] = 1
	s.closed = true
	if s.offer(p) {
		t.Fatal("closed channel")
	}
}
