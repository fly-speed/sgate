package vpn

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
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
	p[1] = 0 // Ordinary traffic. Priority tests set DSCP explicitly.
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

func TestMeshSmallBatchMixedSources(t *testing.T) {
	remote := MeshMember{ID: "a", IP: netip.MustParseAddr("10.77.1.1"), Pool: netip.MustParsePrefix("10.77.1.0/24")}
	local := MeshMember{ID: "c", IP: netip.MustParseAddr("10.77.3.1"), Pool: netip.MustParsePrefix("10.77.3.0/24")}
	dev := newMemoryDevice()
	s := &Server{dev: dev, cfg: Config{MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "c", Members: []MeshMember{remote, local}}}}
	valid := smallPacket(remote.IP.String(), local.IP.String())
	other := smallPacket("10.77.2.1", local.IP.String())
	client := smallPacket(remote.IP.String(), "10.77.3.2")
	bad := bytes.Clone(valid)
	bad[3]--
	s.receiveMeshBatch(remote, [][]byte{valid, valid, bad, valid, other, valid, client, valid}, nil, nil, &meshHostBatch{})
	if len(dev.in) != 5 || s.cfg.Stats.drops.Load() != 3 {
		t.Fatalf("delivered %d, dropped %d", len(dev.in), s.cfg.Stats.drops.Load())
	}
	for len(dev.in) > 0 {
		if !bytes.Equal(<-dev.in, valid) {
			t.Fatal("invalid packet passed the batch check")
		}
	}
}

func relayBatchFixture(t testing.TB) (*Server, MeshMember, *overlayLink, [][]byte) {
	t.Helper()
	from := MeshMember{ID: "a", IP: netip.MustParseAddr("10.77.1.1"), Pool: netip.MustParsePrefix("10.77.1.0/24")}
	local := MeshMember{ID: "d", IP: netip.MustParseAddr("10.77.4.1"), Pool: netip.MustParsePrefix("10.77.4.0/24"), Relay: true}
	b := MeshMember{ID: "b", IP: netip.MustParseAddr("10.77.2.1"), Pool: netip.MustParsePrefix("10.77.2.0/24")}
	c := MeshMember{ID: "c", IP: netip.MustParseAddr("10.77.3.1"), Pool: netip.MustParsePrefix("10.77.3.0/24")}
	s := &Server{cfg: Config{MTU: 1280, Stats: &Stats{}, Mesh: &MeshConfig{ID: "d", Members: []MeshMember{local, from, b, c}}}}
	s.mesh = &meshNetwork{s: s}
	x, y := net.Pipe()
	conn := newRecordConnection(x)
	t.Cleanup(func() { y.Close(); conn.CloseWithError(0, "test") })
	l := newOverlayTransportLink(conn, conn.control, s.cfg.Stats)
	l.routing, l.multiHop = true, true
	s.mesh.routes.Store(&meshRouteTable{routes: map[string]meshRoute{"b": {next: "c", hops: 2, link: l}, "c": {next: "c", hops: 1, link: l}}})
	packets := make([][]byte, 10)
	for i := range packets {
		dst := b.IP
		if i%2 == 0 {
			dst = c.IP
		}
		packets[i] = smallPacket(from.IP.String(), dst.String())
	}
	return s, from, l, packets
}

func TestMeshSmallRelayBatch(t *testing.T) {
	s, from, l, packets := relayBatchFixture(t)
	packets[4][8] = 1
	packets[7][12] = 192
	s.receiveMeshBatch(from, packets, nil, nil, &meshHostBatch{})
	if len(l.queue) != 8 || s.cfg.Stats.drops.Load() != 2 {
		t.Fatalf("queued %d drops %d", len(l.queue), s.cfg.Stats.drops.Load())
	}
	for i, p := range packets {
		if i == 4 || i == 7 {
			continue
		}
		item := <-l.queue
		want := make([]byte, len(p))
		if !meshTransitPacket(want, p) || !bytes.Equal(item.data[:item.n], want) || item.ingress != "a" {
			t.Fatalf("wrong transit at %d", i)
		}
		overlayPackets.Put(item)
	}
	pair := meshHostPair(packets[0])
	var b meshHostBatch
	b.refresh(s)
	b.remember(pair, l, time.Now().Add(time.Second))
	if next, ok := b.lookup(s, pair); !ok || next != l {
		t.Fatal("cache miss")
	}
	s.mesh.routes.Store(&meshRouteTable{})
	if _, ok := b.lookup(s, pair); ok {
		t.Fatal("obsolete route accepted")
	}
	s.cfg.Mesh.addresses = &meshAddressState{}
	b = meshHostBatch{}
	b.refresh(s)
	b.remember(pair, l, time.Now().Add(-time.Second))
	if _, ok := b.lookup(s, pair); ok {
		t.Fatal("expired route accepted")
	}
	b = meshHostBatch{}
	b.refresh(s)
	b.remember(pair, nil, time.Time{})
	s.cfg.Mesh.addresses.table.Store(&meshAddressTable{})
	if _, ok := b.lookup(s, pair); ok {
		t.Fatal("changed owner accepted")
	}
}

func BenchmarkMeshRelayBatch(b *testing.B) {
	for _, mode := range []string{"individual", "batch", "session"} {
		b.Run(mode, func(b *testing.B) {
			s, from, l, packets := relayBatchFixture(b)
			var cache meshHostBatch
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if mode == "individual" {
					for _, p := range packets {
						s.receiveMeshPacket(from, p, nil, nil, true)
					}
				} else if mode == "session" {
					s.receiveMeshBatch(from, packets, nil, nil, &cache)
				} else {
					s.receiveMeshBatch(from, packets, nil, nil, &meshHostBatch{})
				}
				if len(l.queue) != len(packets) {
					b.Fatal("unexpected drop")
				}
				for range packets {
					overlayPackets.Put(<-l.queue)
				}
			}
		})
	}
}

func TestMeshSmallTUNHost(t *testing.T) {
	s, _, l, _ := relayBatchFixture(t)
	l.smallBatch = true
	var cache meshHostBatch
	p := smallPacket("10.77.4.1", "10.77.2.1")
	if cache.tunHost(s, p) != l || cache.tunHost(s, p) != l || cache.used != 1 {
		t.Fatal("expected positive host entry")
	}
	for _, bad := range [][]byte{smallPacket("10.77.4.2", "10.77.2.1"), smallPacket("10.77.4.1", "10.77.2.2"), p[:27], p[:60]} {
		if cache.tunHost(s, bad) != nil {
			t.Fatal("invalid or client traffic")
		}
	}
	s.cfg.Mesh.addresses = &meshAddressState{local: s.cfg.Mesh.local()}
	s.cfg.Mesh.addresses.table.Store(&meshAddressTable{})
	if cache.tunHost(s, p) != nil {
		t.Fatal("address table changed")
	}
	s.cfg.Mesh.addresses.table.Store(&meshAddressTable{members: s.cfg.Mesh.Members})
	if cache.tunHost(s, p) != l {
		t.Fatal("restored membership")
	}
	s.mesh.routes.Store(&meshRouteTable{})
	if cache.tunHost(s, p) != nil {
		t.Fatal("route withdrawn")
	}
}

func BenchmarkMeshSmallTUNHost(b *testing.B) {
	for _, cached := range []bool{false, true} {
		b.Run(map[bool]string{false: "lookup", true: "cache"}[cached], func(b *testing.B) {
			s, _, l, _ := relayBatchFixture(b)
			l.smallBatch = true
			var cache meshHostBatch
			p := smallPacket("10.77.4.1", "10.77.2.1")
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if cached {
					if link := cache.tunHost(s, p); link == nil || !link.send(p) {
						b.Fatal("miss")
					}
				} else {
					s.mu.Lock()
					_, dst, valid := ipv4(p, s.cfg.MTU)
					if !valid || s.peers[dst] != nil || !s.mesh.send(dst, p) {
						b.Fatal("invalid")
					}
					s.mu.Unlock()
				}
				overlayPackets.Put(<-l.queue)
			}
		})
	}
}

func TestMeshSmallSessionCache(t *testing.T) {
	s, from, l, packets := relayBatchFixture(t)
	var cache meshHostBatch
	send := func(want int) {
		t.Helper()
		s.receiveMeshBatch(from, packets, nil, nil, &cache)
		if len(l.queue) != want {
			t.Fatalf("forwarded %d, want %d", len(l.queue), want)
		}
		for len(l.queue) > 0 {
			overlayPackets.Put(<-l.queue)
		}
	}
	send(10)
	send(10)
	current := s.mesh.routes.Load()
	s.mesh.routes.Store(&meshRouteTable{})
	send(0)
	s.mesh.routes.Store(current)
	send(10)
	s.cfg.Mesh.addresses = &meshAddressState{local: s.cfg.Mesh.local()}
	s.cfg.Mesh.addresses.table.Store(&meshAddressTable{})
	send(0)
	s.cfg.Mesh.addresses.table.Store(&meshAddressTable{members: s.cfg.Mesh.Members})
	send(10)
	l.conn.CloseWithError(0, "test")
	send(0)
}

func TestMeshRelayHostCache(t *testing.T) {
	s, _, link, _ := relayBatchFixture(t)
	from := MeshMember{ID: "c", Relay: true}
	p := smallPacket("10.77.2.1", "10.77.4.1")
	var b meshHostBatch
	b.refresh(s)
	var host [][]byte
	s.receiveMeshChecked(from, p, &host, link, true, &b)
	pair := meshHostPair(p)
	if _, ok := b.lookupFrom(s, pair, link, "c"); !ok || len(host) != 1 {
		t.Fatal("valid reverse path missed")
	}
	for _, id := range []string{"", "b"} {
		if _, ok := b.lookupFrom(s, pair, link, id); ok {
			t.Fatal("unauthorized relay hit")
		}
	}
	if _, ok := b.lookupFrom(s, pair, &overlayLink{}, "c"); ok {
		t.Fatal("replaced session hit")
	}
	if _, ok := b.lookup(s, pair); ok {
		t.Fatal("outbound cache hit")
	}
	b.entries[0].until = time.Now().Add(-time.Second)
	if _, ok := b.lookupFrom(s, pair, link, "c"); ok {
		t.Fatal("expired reverse path hit")
	}
	b.entries[0].until = time.Time{}
	old := s.mesh.routes.Load()
	s.mesh.routes.Store(&meshRouteTable{})
	if _, ok := b.lookupFrom(s, pair, link, "c"); ok {
		t.Fatal("withdrawn path hit")
	}
	s.mesh.routes.Store(old)
	link.conn.CloseWithError(0, "test")
	if _, ok := b.lookupFrom(s, pair, link, "c"); ok {
		t.Fatal("closed link hit")
	}
}
func BenchmarkRelayHostDelivery(b *testing.B) {
	s, _, link, _ := relayBatchFixture(b)
	from := MeshMember{ID: "c", Relay: true}
	p := smallPacket("10.77.2.1", "10.77.4.1")
	var batch meshHostBatch
	var a [8][]byte
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		batch.refresh(s)
		host := a[:0]
		for j := 0; j < 8; j++ {
			if _, ok := batch.lookupFrom(s, meshHostPair(p), link, "c"); ok {
				host = append(host, p)
				continue
			}
			s.receiveMeshChecked(from, p, &host, link, true, &batch)
		}
		if len(host) != 8 {
			b.Fatal("missing")
		}
	}
}

func TestMeshSmallInterleavedRelay(t *testing.T) {
	s, from, l, packets := relayBatchFixture(t)
	dev := newMemoryDevice()
	s.dev = dev
	l.schedule = &meshSmallSchedule{wake: make(chan struct{}, 1)}
	host := smallPacket(from.IP.String(), "10.77.4.1")
	var cache meshHostBatch
	cache.refresh(s)
	until := time.Now().Add(time.Second)
	cache.remember(meshHostPair(host), nil, until)
	cache.remember(meshHostPair(packets[0]), l, until)
	s.receiveMeshBatch(from, [][]byte{packets[0], host, packets[0]}, nil, nil, &cache)
	if len(dev.in) != 1 || len(l.queue) != 2 || !bytes.Equal(<-dev.in, host) {
		t.Fatalf("host %d relay %d", len(dev.in), len(l.queue))
	}
	first, last := <-l.queue, <-l.queue
	defer overlayPackets.Put(first)
	defer overlayPackets.Put(last)
	if first.queuedAt.IsZero() || first.queuedAt != last.queuedAt {
		t.Fatal("local delivery split the relay burst")
	}
}
