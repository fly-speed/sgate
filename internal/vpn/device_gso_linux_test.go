//go:build linux

package vpn

import (
	"bytes"
	"io"
	"os"
	"testing"
)

type fakeLinuxGSO struct {
	file  *os.File
	calls int
}

func (f *fakeLinuxGSO) File() *os.File { return f.file }
func (f *fakeLinuxGSO) Close() error   { return f.file.Close() }
func (f *fakeLinuxGSO) BatchSize() int { return 40 }
func (f *fakeLinuxGSO) Write(bufs [][]byte, offset int) (int, error) {
	total := 0
	for _, buf := range bufs {
		n, err := f.file.Write(buf[offset-10:])
		total += n
		if err != nil {
			return total, err
		}
		// Model the native GRO writer mutating its workspace.
		if len(buf) > offset {
			buf[offset] ^= 0xff
		}
	}
	if len(bufs) > 1 {
		bufs[0], bufs[len(bufs)-1] = bufs[len(bufs)-1], bufs[0]
	}
	return total, nil
}
func (f *fakeLinuxGSO) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	f.calls++
	for i := 0; i < 40; i++ {
		p := queuePacket(1000, 60)
		p[24] = byte(i)
		copy(bufs[i][offset:], p)
		sizes[i] = len(p)
	}
	return 40, io.EOF
}
func TestLinuxGSOAdapterPreservesLargeBurstTailAndReadCompatibility(t *testing.T) {
	native := &fakeLinuxGSO{}
	dev := newLinuxGSOTUN(native)
	r := newDevicePacketReader(&TUN{backend: dev})
	for _, start := range []int{0, 16, 32} {
		packets, err := r.read()
		if err != nil || len(packets) != min(16, 40-start) {
			t.Fatal("lost GSO tail", len(packets), err)
		}
		for i, p := range packets {
			if p[24] != byte(start+i) {
				t.Fatal("GSO packets reordered")
			}
		}
	}
	if _, err := r.read(); err != io.EOF || native.calls != 1 {
		t.Fatal("read GSO again before tail drained", err)
	}
	native.calls = 0
	dev = newLinuxGSOTUN(native)
	p := make([]byte, 1500)
	for i := 0; i < 40; i++ {
		n, err := dev.Read(p)
		if err != nil || n != 60 || p[24] != byte(i) {
			t.Fatal("legacy Read lost packet", i, err)
		}
	}
	if _, err := dev.Read(p); err != io.EOF || native.calls != 1 {
		t.Fatal("legacy Read lost trailing error", err)
	}
}
func TestLinuxGSOAdapterWritesOrdinaryPacketWithVirtioHeader(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	dev := newLinuxGSOTUN(&fakeLinuxGSO{file: writer})
	packet := queuePacket(1000, 60)
	for i := 0; i < 2; i++ {
		n, err := dev.Write(packet)
		if err != nil || n != len(packet) {
			t.Fatal("bad IP write count", n, err)
		}
		wire := make([]byte, len(packet)+10)
		if _, err := io.ReadFull(reader, wire); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(wire[:10], make([]byte, 10)) || !bytes.Equal(wire[10:], packet) {
			t.Fatal("virtio framing changed IP bytes")
		}
	}
}

func TestLinuxGROBatchPreservesCallerPacketsAndReusesHeadroom(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	dev := newLinuxGSOTUN(&fakeLinuxGSO{file: writer})
	packets := [][]byte{queuePacket(1000, 60), queuePacket(1000, 100), queuePacket(2000, 80)}
	original := make([][]byte, len(packets))
	for i, p := range packets {
		original[i] = append([]byte(nil), p...)
	}
	for attempt := 0; attempt < 2; attempt++ {
		n, err := dev.WritePackets(packets)
		if err != nil || n != len(packets) {
			t.Fatal("wrong logical packet count", n, err)
		}
		for i, p := range packets {
			wire := make([]byte, 10+len(p))
			if _, err := io.ReadFull(reader, wire); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(wire[:10], make([]byte, 10)) || !bytes.Equal(wire[10:], original[i]) || !bytes.Equal(p, original[i]) {
				t.Fatal("GRO workspace aliases caller")
			}
		}
	}
}

func TestLinuxGSOBorrowedSegments(t *testing.T) {
	d := newLinuxGSOTUN(&fakeLinuxGSO{})
	r := newDevicePacketReader(&TUN{backend: d})
	if !r.borrowed || cap(r.buffers[0]) != 0 {
		t.Fatal("redundant input storage")
	}
	b, err := r.read()
	if err != nil || len(b) != reliableBatchPackets {
		t.Fatal(err)
	}
	for i, v := range b {
		if &v[0] != &d.buffers[i][0] || len(v) != cap(v) {
			t.Fatal("segment copied or unbounded")
		}
	}
}

func TestDistinctShortUDP(t *testing.T) {
	a := smallPacket("10.77.1.1", "10.77.2.1")
	b := bytes.Clone(a)
	b[21]++
	if !distinctShortUDP([][]byte{a, b}) {
		t.Fatal("different source ports should bypass GRO")
	}
	collision := bytes.Clone(a)
	collision[21] ^= 64
	if !distinctShortUDP([][]byte{a, collision, b}) || distinctShortUDP([][]byte{a, collision, b, bytes.Clone(collision)}) {
		t.Fatal("fingerprint collision must fall back to the complete tuple")
	}
	c := bytes.Clone(a)
	c[28]++
	if distinctShortUDP([][]byte{a, b, c}) {
		t.Fatal("same flow with different payload must retain GRO")
	}
	tcp, dns := bytes.Clone(b), bytes.Clone(b)
	tcp[9] = 6
	dns[22], dns[23] = 0, 53
	for _, other := range [][]byte{a[:19], tcp, dns} {
		if distinctShortUDP([][]byte{a, other}) {
			t.Fatal("unexpected fast path for non-UDP or truncated packet")
		}
	}
}

func TestLinuxShortBatchBoundaries(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	d := newLinuxGSOTUN(&fakeLinuxGSO{file: w})
	p := smallPacket("10.77.1.1", "10.77.2.1")
	q := bytes.Clone(p)
	q[21]++
	d.shortWriter.nonblock = true
	if n, e := d.Write(p); n != len(p) || e != nil || d.single[0] != nil || d.writer == nil {
		t.Fatal("single write", n, e)
	}
	got := make([]byte, 10+len(p))
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, append(make([]byte, 10), p...)) {
		t.Fatal("single packet", err)
	}
	for i := 0; i < 2; i++ {
		if n, e := d.WritePackets([][]byte{p, q}); n != 2 || e != nil {
			t.Fatal(n, e)
		}
		for _, want := range [][]byte{p, q} {
			got := make([]byte, 10+len(want))
			if _, e := io.ReadFull(r, got); e != nil || !bytes.Equal(got[10:], want) || !bytes.Equal(got[:10], make([]byte, 10)) {
				t.Fatal("virtio packet", e)
			}
		}
	}
	w.Close()
	if n, e := d.WritePackets([][]byte{p, q}); n != 0 || e == nil {
		t.Fatal("closed descriptor", n, e)
	}
}

func BenchmarkDistinctShortUDP(b *testing.B) {
	for _, tc := range []struct {
		name             string
		srcStep, dstStep int
	}{
		{"both", 1, 1}, {"source", 1, 0}, {"destination", 0, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var packets [reliableBatchPackets][]byte
			for i := range packets {
				p := smallPacket("10.77.1.1", "10.77.2.1")
				p[21] = byte(100 + tc.srcStep*i)
				p[23] = byte(200 + tc.dstStep*i)
				packets[i] = p
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !distinctShortUDP(packets[:]) {
					b.Fatal("merged different flows")
				}
			}
		})
	}
}

type borrowedLinuxFixture struct {
	fakeLinuxGSO
	view []byte
}

func (f *borrowedLinuxFixture) ReadBorrowed(bufs [][]byte, sizes []int) (int, []byte, error) {
	if f.calls == 0 {
		f.calls++
		sizes[0] = len(f.view)
		return 1, f.view, nil
	}
	n, err := f.Read(bufs, sizes, 0)
	return n, nil, err
}
func TestLinuxBorrowedThenSplit(t *testing.T) {
	f := &borrowedLinuxFixture{view: make([]byte, 92, 200)}
	d := newLinuxGSOTUN(f)
	r := newDevicePacketReader(&TUN{backend: d})
	p, e := r.read()
	if e != nil || len(p) != 1 || cap(p[0]) != 92 || &p[0][0] != &f.view[0] {
		t.Fatal("view lost", e)
	}
	for j := 0; j < 40; j += 16 {
		p, e = r.read()
		if e != nil || len(p) != min(16, 40-j) || p[0][24] != byte(j) {
			t.Fatal("bad split", j, e)
		}
	}
	if _, e = r.read(); e != io.EOF || f.calls != 2 {
		t.Fatal("lost pending error", e)
	}
}

func TestMeshBorrowedPrefixDelivery(t *testing.T) {
	for _, prefix := range []int{0, 3, 7, 8, 24} {
		native := &fakeLinuxGSO{}
		dev := newLinuxGSOTUN(native)
		dev.count, dev.pending = meshReadSlots, io.EOF
		for i := 0; i < dev.count; i++ {
			p := smallPacket("10.77.4.1", "10.77.2.1")
			p[28] = byte(i)
			dev.sizes[i] = copy(dev.buffers[i], p)
		}
		r := newDevicePacketReader(&TUN{backend: dev})
		r.enableMeshPrefix()
		batch, e := r.read()
		if e != nil || len(batch) != meshReadSlots {
			t.Fatal(len(batch), e)
		}
		n := prefix
		for batch = r.limitFallback(batch[prefix:]); ; batch, e = r.read() {
			if e == io.EOF {
				break
			}
			if e != nil || len(batch) > reliableBatchPackets {
				t.Fatal(len(batch), e)
			}
			for _, p := range batch {
				if int(p[28]) != n {
					t.Fatal("out of order", prefix, n, p[28])
				}
				n++
			}
		}
		if n != meshReadSlots || native.calls != 0 {
			t.Fatal(n, native.calls)
		}
	}
}
func TestMeshBorrowedTCPBoundaries(t *testing.T) {
	native := &fakeLinuxGSO{}
	r := newDevicePacketReader(&TUN{backend: newLinuxGSOTUN(native)})
	r.enableMeshPrefix()
	for _, want := range []int{16, 16, 8} {
		p, e := r.read()
		if e != nil || len(p) != want {
			t.Fatal(len(p), e)
		}
	}
	if _, e := r.read(); e != io.EOF || native.calls != 1 {
		t.Fatal(e, native.calls)
	}
}
