package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func meshTestACK(ack uint32) []byte {
	p := meshTCPPacket("10.77.4.1", "10.77.3.1", 77)[:40]
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[20:22], 35000)
	binary.BigEndian.PutUint16(p[22:24], 8000)
	p[33] = 0x10
	binary.BigEndian.PutUint16(p[34:], 4096)
	binary.BigEndian.PutUint32(p[28:32], ack)
	p[10], p[11], p[36], p[37] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(p[10:12], testChecksum(p[:20]))
	binary.BigEndian.PutUint16(p[36:38], testTCPChecksum(p))
	return p
}

func TestMeshACKCoalescingPreservesTCPRecoveryAndBoundaries(t *testing.T) {
	for _, kind := range []string{"advance", "duplicate-sack", "duplicate-before-advance", "window-update", "other-flow", "other-sequence", "ecn", "wrap", "data", "out-of-order"} {
		t.Run(kind, func(t *testing.T) {
			a, b, c := meshTestACK(100), meshTestACK(200), meshTestACK(300)
			want := []int{2}
			switch kind {
			case "duplicate-sack":
				b = append(b, []byte{1, 1, 5, 10, 0, 0, 1, 144, 0, 0, 1, 244}...)
				b[32] = 0x80
				binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
				binary.BigEndian.PutUint32(b[28:32], 100)
				binary.BigEndian.PutUint32(c[28:32], 100)
				want = []int{0, 1, 2}
			case "duplicate-before-advance":
				binary.BigEndian.PutUint32(b[28:32], 100)
				want = []int{0, 1, 2}
			case "window-update":
				binary.BigEndian.PutUint32(b[28:32], 100)
				binary.BigEndian.PutUint32(c[28:32], 100)
				binary.BigEndian.PutUint16(b[34:36], 0)
				want = []int{0, 1, 2}
			case "other-flow":
				b[20]++
				want = []int{1, 2}
			case "other-sequence":
				b[24]++
				want = []int{1, 2}
			case "ecn":
				b[33] |= 0x40
				want = []int{1, 2}
			case "wrap":
				binary.BigEndian.PutUint32(a[28:32], 0xfffffff0)
				binary.BigEndian.PutUint32(b[28:32], 8)
				binary.BigEndian.PutUint32(c[28:32], 32)
			case "data":
				b = meshTCPPacket("10.77.4.1", "10.77.3.1", 77)
				want = []int{1, 2}
			case "out-of-order":
				binary.BigEndian.PutUint32(a[28:32], 300)
				binary.BigEndian.PutUint32(b[28:32], 200)
				binary.BigEndian.PutUint32(c[28:32], 100)
				want = []int{0, 1, 2}
			}
			in := [][]byte{a, b, c}
			for _, packet := range in {
				h := int(packet[0]&15) * 4
				packet[10], packet[11], packet[h+16], packet[h+17] = 0, 0, 0, 0
				binary.BigEndian.PutUint16(packet[10:12], testChecksum(packet[:h]))
				binary.BigEndian.PutUint16(packet[h+16:h+18], testTCPChecksum(packet))
			}
			saved := [][]byte{bytes.Clone(a), bytes.Clone(b), bytes.Clone(c)}
			got := coalesceMeshACKs(in)
			if len(got) != len(want) {
				t.Fatalf("got %d ACKs, want %d", len(got), len(want))
			}
			for i, j := range want {
				if !bytes.Equal(got[i], saved[j]) {
					t.Fatalf("packet changed/reordered at %d", i)
				}
			}
		})
	}
}

func BenchmarkMeshACKCoalescing(b *testing.B) {
	var original, working [reliableBatchPackets][]byte
	for i := range original {
		original[i] = meshTestACK(uint32(i+1) * 1240)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		copy(working[:], original[:])
		coalesceMeshACKs(working[:])
	}
}

func TestMeshACKBatchDeadlineUrgencyAndCancellation(t *testing.T) {
	makePacket := func(p []byte) *overlayPacket { v := new(overlayPacket); v.n = copy(v.data[:], p); return v }
	for _, kind := range []string{"deadline", "urgent-udp", "urgent-sack", "duplicate", "short-flow", "advance", "cancel", "no-delay"} {
		t.Run(kind, func(t *testing.T) {
			q := make(chan *overlayPacket, 16)
			var owned [16]*overlayPacket
			owned[0] = makePacket(meshTestACK(100))
			timer := time.NewTimer(time.Hour)
			timer.Stop()
			defer timer.Stop()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			delay := 2 * time.Millisecond
			want := 1
			switch kind {
			case "duplicate", "short-flow":
				p := meshTestACK(100)
				if kind == "short-flow" {
					p[21]++
					binary.BigEndian.PutUint32(p[28:], 200)
				}
				q <- makePacket(p)
				want = 2
				delay = time.Hour
			case "urgent-udp":
				p := append([]byte(nil), owned[0].data[:owned[0].n]...)
				p[9] = 17
				q <- makePacket(p)
				want = 2
				delay = time.Hour
			case "urgent-sack":
				p := append(meshTestACK(200), 1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2)
				p[32] = 0x80
				q <- makePacket(p)
				want = 2
				delay = time.Hour
			case "advance":
				q <- makePacket(meshTestACK(200))
				q <- makePacket(meshTestACK(300))
				want = 3
			case "cancel":
				cancel()
				delay = time.Hour
			case "no-delay":
				delay = 0
			}
			done := make(chan int, 1)
			go func() { done <- collectMeshACKBatch(ctx, q, owned[:], delay, timer) }()
			select {
			case n := <-done:
				if n != want {
					t.Fatal(n, want)
				}
			case <-time.After(time.Second):
				cancel()
				<-done
				t.Fatal("batch did not flush on urgency/deadline/cancel")
			}
		})
	}
}

func TestMeshACKRecoverySignalsNeverCoalesced(t *testing.T) {
	for _, kind := range []string{"sack", "ecn"} {
		a, b := meshTestACK(100), meshTestACK(200)
		if kind == "sack" {
			a = append(a, 1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2)
			a[32] = 0x80
		} else {
			a[33] |= 0x40
			b[33] |= 0x40
		}
		if meshACKBatchable(a) {
			t.Fatal("recovery signal eligible for delay")
		}
		if n := len(coalesceMeshACKs([][]byte{a, b})); n != 2 {
			t.Fatal("recovery signal discarded", n)
		}
	}
}

func TestMeshACKInterleaved(t *testing.T) {
	for _, count := range []int{2, 3} {
		var batch [][]byte
		for i := 0; i < 15; i++ {
			p := meshTestACK(uint32(i+1) * 1000)
			p[20] = byte(i % count)
			batch = append(batch, p)
		}
		want := append([][]byte(nil), batch[len(batch)-count:]...)
		got := coalesceMeshACKs(batch)
		if len(got) != count {
			t.Fatal("flow count", len(got))
		}
		for i := range got {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatal("flow reordered")
			}
		}
	}
	a, b, c := meshTestACK(100), meshTestACK(200), meshTestACK(300)
	binary.BigEndian.PutUint16(b[34:], 0)
	if meshACKBatchable(b) {
		t.Fatal("zero window must be immediate")
	}
	if got := coalesceMeshACKs([][]byte{a, b, c}); len(got) != 2 || !bytes.Equal(got[0], b) {
		t.Fatal("zero window lost")
	}
}

func TestMeshACKWindowBulkAndIdle(t *testing.T) {
	var w meshACKWindow
	t0 := time.Now()
	for _, step := range []struct {
		ms   int
		rx   uint64
		want time.Duration
	}{
		{0, 0, 4 * time.Millisecond},
		{110, 120000, 9 * time.Millisecond},
		{115, 121000, 9 * time.Millisecond},
		{230, 125000, 4 * time.Millisecond},
		{350, 250000, 9 * time.Millisecond},
		{600, 500000, 4 * time.Millisecond},
	} {
		if got := w.delay(t0.Add(time.Duration(step.ms)*time.Millisecond), 50*time.Millisecond, step.rx); got != step.want {
			t.Fatal(step, got)
		}
	}
}

func TestMeshACKWindowRTTAndReset(t *testing.T) {
	t0 := time.Now()
	w := meshACKWindow{start: t0}
	if got := w.delay(t0.Add(100*time.Millisecond), 20*time.Millisecond, 125000); got != 4*time.Millisecond {
		t.Fatalf("bulk ACK wait exceeded RTT budget: %v", got)
	}
	if got := w.delay(t0.Add(200*time.Millisecond), 20*time.Millisecond, 0); got != 2*time.Millisecond {
		t.Fatalf("counter reset retained bulk ACK wait: %v", got)
	}
}

func TestMeshACKFlowDelay(t *testing.T) {
	t0 := time.Now()
	w := meshACKWindow{start: t0, bulk: true}
	for i, tc := range []struct {
		ack  uint32
		port byte
		wait time.Duration
	}{
		{100, 1, 0}, {20100, 1, 15}, {20100, 1, 0}, {20200, 1, 9}, {20200, 2, 0}, {50200, 1, 15},
	} {
		p := meshTestACK(tc.ack)
		p[21] = tc.port
		if d := w.flowDelay(t0.Add(time.Duration(i)*time.Millisecond), 50*time.Millisecond, 0, p); d != tc.wait*time.Millisecond {
			t.Fatalf("%+v got %v", tc, d)
		}
	}
}
