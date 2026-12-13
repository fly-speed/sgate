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
