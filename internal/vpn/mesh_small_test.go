package vpn

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

type smallCapture struct {
	connection
	frames [][]byte
}

func (c *smallCapture) SendDatagram(b []byte) error {
	c.frames = append(c.frames, bytes.Clone(b))
	return nil
}
func smallPacket(src, dst string) []byte {
	p := ipPacket(src, dst, 92)
	p[6], p[7], p[10], p[11] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(p[10:], testChecksum(p[:20]))
	copy(p[20:], []byte{12, 45, 12, 46, 0, 72, 0, 0})
	return p
}

func TestMeshSmallLossAndReordering(t *testing.T) {
	c := new(smallCapture)
	m := new(meshQUICMetrics)
	now := time.Now()
	m.lastLoss.Store(now.UnixNano())
	m.cwnd.Store(16000)
	l := &overlayLink{conn: c, meshQUIC: m}
	var s meshSmallSender
	p := smallPacket("10.77.1.1", "10.77.2.1")
	for i := 0; i < 3; i++ {
		if i == 2 {
			l.allow = func([]byte) bool { return false }
		}
		p[28] = byte(i)
		n, err := s.send(l, [][]byte{p, p}, now.Add(time.Duration(i)*time.Millisecond))
		if err != nil || n != 2 {
			t.Fatal(n, err)
		}
	}
	if c.frames[2][1] != 0 {
		t.Fatal("replayed after revoke")
	}
	var w meshSmallWindow
	read := func(f []byte, n int) {
		a, ok := w.decode(f, 1280, nil, m)
		if !ok || len(a) != n {
			t.Fatal(ok, len(a), n)
		}
		if n == 4 && (a[0][28] != 0 || a[2][28] != 1) {
			t.Fatal("wrong recovery order")
		}
	}
	for _, bad := range [][]byte{c.frames[1][:21], c.frames[1][:len(c.frames[1])-1], make([]byte, meshSmallMax+1)} {
		if _, ok := w.decode(bad, 1280, nil, m); ok {
			t.Fatal("accepted malformed batch")
		}
	}
	read(c.frames[1], 4)
	read(c.frames[0], 0)
	read(c.frames[1], 0)
	read(c.frames[2], 2)
	if m.smallRecovered.Load() != 2 {
		t.Fatal("recovery accounting")
	}
}
func TestMeshSmallQUIC(t *testing.T) {
	servers, _, dev := meshFixture(t, 2, false, "quic")
	for i := 0; i < 2; i++ {
		packets := map[string]int{}
		for j := 0; j < 12; j++ {
			p := smallPacket(servers[i].cfg.gateway().String(), servers[1-i].cfg.gateway().String())
			dev[i].out <- p
			packets[string(p)] = j
		}
		for j := 0; j < 12; j++ {
			select {
			case p := <-dev[1-i].in:
				idx, ok := packets[string(p)]
				if !ok {
					t.Fatalf("changed/duplicate packet %x", p)
				}
				if idx != j {
					t.Logf("datagram reordered %d vs %d", idx, j)
				}
				delete(packets, string(p))
			case <-time.After(2 * time.Second):
				t.Fatal("missing", len(packets))
			}
		}
	}
}

func TestMeshSmallLimits(t *testing.T) {
	p := smallPacket("10.77.1.1", "10.77.2.1")
	for _, edit := range []func([]byte){
		func(b []byte) { b[9] = 6 }, func(b []byte) { b[9] = 1 }, func(b []byte) { b[6] = 0x20 }, func(b []byte) { b[7] = 1 },
		func(b []byte) { binary.BigEndian.PutUint16(b[20:], 53) }, func(b []byte) { binary.BigEndian.PutUint16(b[22:], 53) },
		func(b []byte) { b[0] = 0x46 }, func(b []byte) { b[3]++ },
	} {
		b := bytes.Clone(p)
		edit(b)
		if meshSmallUDP(b) {
			t.Fatal("ineligible packet batched")
		}
	}
	c := new(smallCapture)
	m := new(meshQUICMetrics)
	now := time.Now()
	m.lastLoss.Store(now.UnixNano())
	l := &overlayLink{conn: c, meshQUIC: m}
	var s meshSmallSender
	batch := make([][]byte, reliableBatchPackets)
	for i := range batch {
		batch[i] = p
	}
	for len(batch) > 0 {
		n, err := s.send(l, batch, now)
		if err != nil || n < 1 {
			t.Fatal(n, err)
		}
		batch = batch[n:]
	}
	if len(c.frames) != 2 {
		t.Fatal("expected two bounded datagrams")
	}
	var w meshSmallWindow
	total := 0
	for _, f := range c.frames {
		if f[1] != 0 || len(f) > meshSmallMax {
			t.Fatal("redundancy without congestion room or oversize")
		}
		group, valid := w.decode(f, 1280, nil, m)
		if !valid {
			t.Fatal("batch rejected")
		}
		total += len(group)
	}
	if total != reliableBatchPackets {
		t.Fatal(total)
	}
}
