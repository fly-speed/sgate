//go:build linux

package vpn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"runtime/metrics"
	"sort"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func labID(i int) string   { return fmt.Sprintf("node-%d.test", i) }
func labIP(i int) string   { return fmt.Sprintf("10.77.%d.1", 16+i) }
func labAddr(i int) string { return fmt.Sprintf("127.0.0.1:%d", 18000+i) }

// Run using scripts/mesh-tun-lab.sh in a private Linux network namespace.
// Only node 3 owns a real TUN. Its resource usage excludes the generator
// and the three memory-backed peers. By default node 1 cannot relay, so traffic
// between nodes 0 and 2 must traverse node 3. In leaf mode node 1 relays instead.
func TestMeshRealTUNLab(t *testing.T) {
	host, _ := os.Readlink("/proc/1/ns/net")
	here, _ := os.Readlink("/proc/self/ns/net")
	if host == here || host == "" || here == "" || os.Getenv("SGATE_MESH_TUN_LAB") != "1" {
		t.SkipNow()
	}
	ifs, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	for _, d := range ifs {
		if d.Name != "lo" && d.Name != "lab0" {
			t.Fatal("private network namespace required")
		}
	}
	ok := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	mode := os.Getenv("SGATE_LAB_ROLE")
	if mode == "setup" {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ok(e)
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, e := x509.CreateCertificate(rand.Reader, ca, ca, &k.PublicKey, k)
		ok(e)
		f, e := os.OpenFile("ca", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		ok(e)
		_, e = f.Write(der)
		ok(e)
		ok(f.Close())
		for i := 0; i < 4; i++ {
			leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{labID(i)}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
			priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			ok(e)
			cert, e := x509.CreateCertificate(rand.Reader, leaf, ca, &priv.PublicKey, k)
			ok(e)
			raw, e := x509.MarshalECPrivateKey(priv)
			ok(e)
			ok(os.WriteFile(labID(i), cert, 0600))
			ok(os.WriteFile(labID(i)+".key", raw, 0600))
		}
		return
	}
	if mode != "dut" && mode != "other" {
		t.Fatal("unknown lab role")
	}
	dut := mode == "dut"
	read := func(p string) []byte { v, e := os.ReadFile(p); ok(e); return v }
	ca, e := x509.ParseCertificate(read("ca"))
	ok(e)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A dedicated listener port for edge 2—3 lets netem affect only
	// that edge. Both reverse paths must be independently authorized.
	alternate := os.Getenv("SGATE_LAB_FAULTS") == "alternate"
	noRelay := 1
	if os.Getenv("SGATE_LAB_LEAF") == "1" {
		noRelay = 3
	}
	if alternate {
		noRelay = -1
	}
	kind := os.Getenv("SGATE_LAB_TRAFFIC")
	rate := labRate
	switch v := os.Getenv("SGATE_LAB_PPS"); v {
	case "", "320":
	case "128":
		rate = 128
	case "256":
		rate = 256
	default:
		t.Fatalf("unknown SGATE_LAB_PPS %q", v)
	}
	duration := labSeconds
	// Cover the 40 s cost hold and five recovery observations.
	if alternate && os.Getenv("SGATE_LAB_SHORT") != "1" {
		duration = 90
	}
	rounds := rate * duration
	measureRead := kind == "read" || kind == "lookup"
	var sink *labTUNSink
	var mem [3]*memoryDevice
	var nodes [4]*Server
	for i := 0; i < 4; i++ {
		if (i == 3) != dut {
			continue
		}
		k, e := x509.ParseECPrivateKey(read(labID(i) + ".key"))
		ok(e)
		m := &MeshConfig{ID: labID(i), Listen: labAddr(i), LocalRelay: i != noRelay, TLS: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{read(labID(i))}, PrivateKey: k}}, RootCAs: roots, ClientCAs: roots}}
		for j := 0; j < 4; j++ {
			m.Members = append(m.Members, MeshMember{ID: labID(j), IP: netip.MustParseAddr(labIP(j)), Pool: netip.MustParsePrefix(fmt.Sprintf("10.77.%d.0/24", 16+j)), Endpoints: []string{"quic://" + labAddr(j)}})
		}
		cfg := Config{Address: "127.0.0.1:0", TLS: seed.TLS, Key: bytes.Repeat([]byte{23}, 32), Network: netip.MustParsePrefix("10.77.0.0/16"), MTU: 1280, AllowClientToClient: true, Stats: &Stats{}, Mesh: m}
		var dev Device
		if dut {
			openDevice := OpenMeshTUN
			if os.Getenv("SGATE_LAB_STANDARD_TUN") == "1" {
				openDevice = OpenTUN
			}
			d, e := openDevice("lab0")
			ok(e)
			dev = d
			if measureRead {
				gso, valid := d.backend.(*linuxGSOTUN)
				if !valid {
					t.Fatal("requires Linux GSO TUN")
				}
				sink = &labTUNSink{linuxGSOTUN: gso, lookup: kind == "lookup", rounds: rounds, done: make(chan struct{})}
				d.backend = sink
			}
			for _, args := range [][]string{{"addr", "add", labIP(3) + "/16", "dev", "lab0"}, {"link", "set", "lab0", "up"}} {
				x, e := exec.Command("ip", args...).CombinedOutput()
				if e != nil {
					t.Fatal(e, string(x))
				}
			}
		} else {
			mem[i] = newMemoryDevice()
			dev = mem[i]
		}
		s, e := ListenServer(cfg, dev)
		ok(e)
		nodes[i] = s
		if sink != nil {
			sink.server = s
		}
		m = s.cfg.Mesh
		m.access = &meshAccessPolicy{grants: map[string]MeshAccessGrant{}}
		var keep []MeshMember
		for j, n := range m.Members {
			if j-i == 2 || i-j == 2 {
				continue
			}
			n.Relay = j != noRelay
			// Dial each edge in one direction only.
			passive := i == 2 || (i == 0 && j == 3) || (i == 1 && j == 0)
			if alternate && ((i == 2 && j == 3) || (i == 3 && j == 2)) {
				passive = i == 3
			}
			if passive {
				n.Endpoints = nil
			}
			if j != i {
				n.Key = fmt.Sprintf("%064x", j*100+i+1)
				m.access.grants[n.ID] = MeshAccessGrant{ID: n.ID, IP: "127.0.0.1", Key: fmt.Sprintf("%064x", i*100+j+1)}
			}
			keep = append(keep, n)
		}
		m.Members = keep
		ok(m.ConfigureAddresses(cfg.Network, fmt.Sprintf("10.77.%d.0/24", 16+i), ""))
		go func() {
			if e := s.Serve(ctx); e != nil && ctx.Err() == nil {
				fmt.Println("serve", e)
			}
		}()
		defer s.Close()
	}
	var start int64
	_, e = fmt.Sscan(string(read("start")), &start)
	ok(e)
	begin := time.UnixMilli(start)
	seconds := time.Duration(duration)
	// Keep the original acceptance cutoff. Observe late arrivals separately
	// so a backed-up path cannot appear to pass by waiting longer.
	audit := os.Getenv("SGATE_LAB_DRAIN") == "1" && !measureRead
	// Optional queue trace on the generator process only. Keep sampling
	// off the measured TUN node and avoid blocking the mesh lock on output.
	if audit && !dut && os.Getenv("SGATE_LAB_CREDIT") == "1" && nodes[2] != nil {
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			m := nodes[2].mesh
			for {
				select {
				case <-stop:
					return
				case now := <-tick.C:
					if now.Before(begin) || now.After(begin.Add(seconds*time.Second)) {
						continue
					}
					if alternate {
						forward, _ := m.route(labID(0))
						reverse, _ := nodes[0].mesh.route(labID(2))
						fmt.Printf("PATH %d %q %q\n", now.Sub(begin).Milliseconds(), forward.next, reverse.next)
						// Observe both relay withdrawal and delayed arrivals. Never
						// take two mesh locks at once or print under either lock.
						local := nodes[0].mesh
						relay, _ := nodes[1].mesh.route(labID(2))
						// Distinguish an alarm-triggered detour from an ordinary
						// cost change and compare the two directions separately.
						for _, pair := range [][2]int{{1, 2}, {2, 1}} {
							network := nodes[pair[0]].mesh
							dst := labID(pair[1])
							network.mu.Lock()
							l := network.links[dst]
							due := network.settling[dst]
							var cost int
							if l != nil {
								cost = l.quality.edgeCost()
							}
							network.mu.Unlock()
							if l != nil && l.meshQUIC != nil && (!due.IsZero() || cost > meshDefaultCost) {
								q := l.meshQUIC
								fmt.Printf("SETTLE %d %d cost=%d remaining_ms=%d gap_age_ms=%d rtt_us=%d pto=%d\n", now.Sub(begin).Milliseconds(), pair[0], cost, max(0, due.Sub(now).Milliseconds()), now.Sub(meshEpoch.Add(time.Duration(q.burstDeadline.Load()))).Milliseconds(), q.rtt.Load(), q.consecutivePTO.Load())
							}
						}
						local.mu.Lock()
						d := local.drains[labID(2)]
						via := labID(1)
						link := local.links[via]
						offer := link != nil && local.advertisedLocked(link, via, labID(2), now)
						left := d.left
						local.mu.Unlock()
						st := nodes[0].cfg.Stats
						fmt.Printf("DRAIN %d %q %t %d %d %d %d\n", now.Sub(begin).Milliseconds(), relay.next, offer, left, st.meshDrained.Load(), st.meshMismatch.Load(), st.meshHeld.Load())
					}
					for _, idx := range []int{1, 3} {
						id := labID(idx)
						m.mu.Lock()
						l := m.links[id]
						if l == nil || l.meshQUIC == nil {
							m.mu.Unlock()
							continue
						}
						q := l.meshQUIC
						route, _ := m.route(labID(0))
						hops := route.next
						degraded := l.quality.outgoing.Degraded
						m.mu.Unlock()
						fmt.Printf("CREDIT %d %d %s %t %d %d %d %d %d %d %d %d %d %d %d\n", now.Sub(begin).Milliseconds(), idx, hops, degraded, len(l.queue), l.queueOverflows.Load(), q.rtt.Load(), q.cwnd.Load(), q.inflight.Load(), q.acked.Load(), q.timeLoss.Load(), q.gapBlocked.Load(), q.smallFrames.Load(), q.smallPackets.Load(), q.consecutivePTO.Load())
					}
				}
			}
		}()
		defer func() { close(stop); <-done }()
	}
	logCounters := func() {
		for i, node := range nodes {
			if node == nil {
				continue
			}
			v := node.cfg.Stats
			t.Logf("AUDIT node=%d drops=%d held=%d released=%d extended=%d expired=%d rejected=%d full=%d mismatch=%d transit_full=%d local_full=%d egress=%d relay=%d", i, v.drops.Load(), v.meshHeld.Load(), v.meshReleased.Load(), v.meshExtended.Load(), v.meshExpired.Load(), v.meshRejected.Load(), v.meshFull.Load(), v.meshMismatch.Load(), v.meshTransitFull.Load(), v.meshLocalFull.Load(), v.meshEgressDenied.Load(), v.meshRelayDenied.Load())
			node.mesh.mu.Lock()
			for id, link := range node.mesh.links {
				q := link.meshQUIC
				if q != nil {
					t.Logf("AUDIT link=%d->%s requests=%d blocked=%d expired=%d retry=%d frames=%d first_stream=%d first_fallback=%d", i, id, q.gapRequests.Load(), q.gapBlocked.Load(), q.gapExpired.Load(), q.gapRetries.Load(), q.smallFrames.Load(), q.gapFirstStream.Load(), q.gapFirstFallback.Load())
				}
			}
			node.mesh.mu.Unlock()
		}
	}

	// Apply the same matrix at generation and at receive verification.
	switch kind {
	case "", "full", "local", "relay", "out", "in", "read", "lookup":
	default:
		t.Fatalf("unknown SGATE_LAB_TRAFFIC %q", kind)
	}
	enabled := func(i, j int) bool {
		if i == j {
			return false
		}
		switch kind {
		case "local":
			return i == 3 || j == 3
		case "relay":
			return i+j == 2
		case "out", "read", "lookup":
			return i == 3
		case "in":
			return j == 3
		case "", "full":
			return true
		}
		return false
	}
	if dut {
		time.Sleep(time.Until(begin))
		for i := 0; i < 3; i++ {
			r, found := nodes[3].mesh.route(labID(i))
			if !found {
				t.Fatal("no route", i)
			}
			t.Log("route", i, r.path)
		}
		drops := nodes[3].cfg.Stats.drops.Load()
		var a, b unix.Rusage
		rxStart := meshReceiveSnapshot()
		before := sampleMeshLab(t)
		ok(unix.Getrusage(unix.RUSAGE_SELF, &a))
		time.Sleep(time.Until(begin.Add(seconds * time.Second)))
		ok(unix.Getrusage(unix.RUSAGE_SELF, &b))
		after := sampleMeshLab(t)
		if rx := meshReceiveSnapshot(); rx != nil {
			for i := range rx.ReceiveBatch {
				rx.ReceiveBatch[i] -= rxStart.ReceiveBatch[i]
			}
			t.Logf("DUT recvmmsg=%d recvmsg=%d recvmsg_packets=%d eagain=%d inline_sendmsg=%d send_errors=%d batches=%v", rx.ReceiveCalls-rxStart.ReceiveCalls, rx.SingleCalls-rxStart.SingleCalls, rx.SinglePackets-rxStart.SinglePackets, rx.ReadWouldBlock-rxStart.ReadWouldBlock, rx.SendCalls-rxStart.SendCalls, rx.SendErrors-rxStart.SendErrors, rx.ReceiveBatch)
		}
		t.Logf("DUT rate=%d read_calls=%d write_calls=%d sched_samples=%d", rate, after.read-before.read, after.write-before.write, after.samples-before.samples)
		t.Logf("DUT user=%.4f kernel=%.4f v=%d iv=%d startup_drops=%d load_drops=%d", (float64(b.Utime.Nano()-a.Utime.Nano())/1e7)/float64(seconds), float64(b.Stime.Nano()-a.Stime.Nano())/1e7/float64(seconds), b.Nvcsw-a.Nvcsw, b.Nivcsw-a.Nivcsw, drops, nodes[3].cfg.Stats.drops.Load()-drops)
		nodes[3].mesh.mu.Lock()
		for id, l := range nodes[3].mesh.links {
			m := l.meshQUIC
			t.Log("DUT batch", id, "packets", m.smallPackets.Load(), "frames", m.smallFrames.Load(), "datagrams", m.datagramPackets.Load(), "timers", m.batchStarts.Load())
			t.Log("DUT relay", id, m.inlineRelay.Load(), m.rtt.Load(), "blocked", m.gapBlocked.Load(), "expired", m.gapExpired.Load(), "streamExpired", m.gapStreamExpired.Load(), "streamHead", m.gapStreamHead.Load(), "retries", m.gapRetries.Load(), "alarms", m.alarmRepair.Load()+m.alarmTimeout.Load()+m.alarmStall.Load()+m.alarmBurst.Load())
		}
		nodes[3].mesh.mu.Unlock()
		if sink != nil {
			select {
			case <-sink.done:
				t.Log("TUN received", sink.count)
			case <-time.After(time.Second):
				t.Fatal("incomplete TUN sample")
			}
		}
		if audit {
			time.Sleep(time.Until(begin.Add(seconds*time.Second + 4*time.Second)))
			logCounters()
		} else {
			time.Sleep(1200 * time.Millisecond)
		}
		return
	}
	var udp [3][64]*net.UDPConn
	var mu sync.Mutex
	var delays []int
	var seen [4][4][]bool
	for i := range seen {
		for j := range seen[i] {
			seen[i][j] = make([]bool, rounds)
		}
	}
	var dup int
	recv := func(i, j int, p []byte) {
		if i == j || i < 0 || i >= 4 || len(p) != 64 {
			return
		}
		q := binary.BigEndian.Uint32(p)
		if q >= uint32(rounds) {
			return
		}
		us := int(time.Now().UnixMicro() - int64(binary.BigEndian.Uint64(p[4:])))
		mu.Lock()
		if !enabled(i, j) {
			t.Errorf("unexpected direction %d->%d", i, j)
		}
		if seen[i][j][q] {
			dup++
			mu.Unlock()
			return
		}
		seen[i][j][q] = true
		delays = append(delays, us)
		mu.Unlock()
	}
	for i, d := range mem {
		go func() {
			for {
				select {
				case <-d.closed:
					return
				case p := <-d.in:
					if len(p) == 92 {
						recv(int(p[14])-16, i, p[28:])
					}
				}
			}
		}()
		for k := 0; k < 64; k++ {
			port := 30000 + 64*i + k
			c, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(labIP(3)), Port: port}, &net.UDPAddr{IP: net.ParseIP(labIP(i)), Port: port})
			ok(e)
			udp[i][k] = c
			defer c.Close()
			go func() {
				var p [128]byte
				for {
					n, e := c.Read(p[:])
					if e != nil {
						return
					}
					recv(i, 3, p[:n])
				}
			}()
		}
	}
	var packets [3][4][]byte
	for i := 0; i < 3; i++ {
		for j := 0; j < 4; j++ {
			if i != j {
				packets[i][j] = smallPacket(labIP(i), labIP(j))
			}
		}
	}
	// Optional isolated-lab input: inject a single local quality alarm at
	// the same offered packet index. Never override the selected route or
	// suppress an earlier alarm. Keep natural convergence as the default.
	fixedAlarm := alternate && audit && os.Getenv("SGATE_LAB_FIXED_ALARM") == "1"
	for r := 0; r < rounds; r++ {
		time.Sleep(time.Until(begin.Add(time.Duration(r) * time.Second / time.Duration(rate))))
		if fixedAlarm && r == 745*rate/100 {
			m := nodes[1].mesh
			m.mu.Lock()
			l := m.links[labID(2)]
			if l == nil || l.conn.Context().Err() != nil || l.quality.edgeCost() == meshMaxCost {
				m.mu.Unlock()
				t.Fatal("cannot inject comparable alarm: link absent or already degraded")
			}
			l.quality.setDegraded(true)
			m.mu.Unlock()
			fmt.Printf("FIXED_ALARM %d %d\n", r, time.Since(begin).Milliseconds())
			m.publishTopology()
		}
		var payload [64]byte
		binary.BigEndian.PutUint32(payload[:], uint32(r))
		binary.BigEndian.PutUint64(payload[4:], uint64(time.Now().UnixMicro()))
		for i := 0; i < 3; i++ {
			if enabled(3, i) {
				_, e := udp[i][r%64].Write(payload[:])
				ok(e)
			}
			for j := 0; j < 4; j++ {
				if !enabled(i, j) {
					continue
				}
				p := bytes.Clone(packets[i][j])
				port := uint16(30000 + 64*i + r%64)
				binary.BigEndian.PutUint16(p[20:], port)
				binary.BigEndian.PutUint16(p[22:], port)
				copy(p[28:], payload[:])
				mem[i].out <- p
			}
		}
	}
	time.Sleep(550 * time.Millisecond)
	if measureRead {
		return
	}
	mu.Lock()
	if audit {
		cutoff := seen
		// Keep the acceptance cutoff independent from late arrivals.
		for i := range seen {
			for j := range seen[i] {
				cutoff[i][j] = append([]bool(nil), seen[i][j]...)
			}
		}
		before := len(delays)
		mu.Unlock()
		time.Sleep(time.Until(begin.Add(seconds*time.Second + 3500*time.Millisecond)))
		logCounters()
		mu.Lock()
		for i := range seen {
			for j := range seen[i] {
				if !enabled(i, j) {
					continue
				}
				bins := make([]int, duration)
				missing, late := 0, 0
				for k, arrived := range seen[i][j][:rounds] {
					if !arrived {
						bins[k/rate]++
						missing++
					} else if !cutoff[i][j][k] {
						late++
					}
				}
				t.Logf("AUDIT direction=%d->%d late=%d missing=%d by_send_second=%v", i, j, late, missing, bins)
			}
		}
		seen, delays = cutoff, delays[:before]
	}
	defer mu.Unlock()
	sort.Ints(delays)
	expected := 0
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			if !enabled(i, j) {
				continue
			}
			expected += rounds
			missing := 0
			for _, v := range seen[i][j][:rounds] {
				if !v {
					missing++
				}
			}
			if missing > 0 {
				t.Errorf("missing %d->%d %d", i, j, missing)
			}
		}
	}
	if dup > 0 {
		t.Errorf("duplicates %d", dup)
	}
	// Include missing packets in the denominator. Late recoveries
	// should not make a blackout look worse than silent loss.
	t.Logf("APP expected=%d within100ms=%d within500ms=%d within1s=%d", expected,
		sort.SearchInts(delays, 100001), sort.SearchInts(delays, 500001), sort.SearchInts(delays, 1000001))
	if len(delays) > 0 {
		t.Logf("APP received=%d p99_us=%d max_us=%d", len(delays), delays[(len(delays)*99+99)/100-1], delays[len(delays)-1])
	}
}

// Read-only controls stop at the TUN or after the same host lookup used
// by the mesh writer. Each direction must deliver every issued sequence.
// No synthetic success is counted as network delivery.
const labRate, labSeconds = 320, 30

type labTUNSink struct {
	*linuxGSOTUN
	server *Server
	cache  meshHostBatch
	lookup bool
	rounds int
	done   chan struct{}
	seen   [3][labRate * 90]bool
	count  int
}

func (r *labTUNSink) ReadPackets(bufs [][]byte) (int, error) {
	for {
		n, err := r.linuxGSOTUN.ReadPackets(bufs)
		if err != nil {
			return 0, err
		}
		for _, p := range bufs[:n] {
			if len(p) != 92 || p[9] != 17 || p[14] != 19 || p[18] < 16 || p[18] > 18 {
				continue
			}
			i := int(p[18]) - 16
			seq := binary.BigEndian.Uint32(p[28:])
			if seq >= uint32(r.rounds) || r.seen[i][seq] {
				return 0, fmt.Errorf("unexpected TUN packet %d/%d", i, seq)
			}
			if r.lookup && r.cache.tunHost(r.server, p) == nil {
				return 0, fmt.Errorf("missing TUN route %d", i)
			}
			r.seen[i][seq] = true
			r.count++
			if r.count == 3*r.rounds {
				close(r.done)
			}
		}
	}
}

// Process-wide counters, measured only at the boundaries. Scheduler
// histogram observations are samples, not a count of goroutine wakes.
type meshLabCounters struct{ read, write, samples uint64 }

func sampleMeshLab(t *testing.T) meshLabCounters {
	t.Helper()
	var c meshLabCounters
	data, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Fatal(err)
	}
	var fields int
	for _, line := range bytes.Split(data, []byte("\n")) {
		var name string
		var count uint64
		if _, err := fmt.Sscan(string(line), &name, &count); err != nil {
			continue
		}
		switch name {
		case "syscr:":
			c.read = count
			fields++
		case "syscw:":
			c.write = count
			fields++
		}
	}
	if fields != 2 {
		t.Fatal("missing syscall counters")
	}
	m := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(m)
	for _, n := range m[0].Value.Float64Histogram().Counts {
		c.samples += n
	}
	return c
}
