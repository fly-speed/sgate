//go:build linux

package vpn

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

// Deliberately independent scalar checksum for packet generation and the
// offload-segmentation oracle, rather than reusing the fast-path checksum.
func referenceIPChecksum(p []byte, initial uint32) uint16 {
	for i, b := range p {
		if i&1 == 0 {
			initial += uint32(b) << 8
		} else {
			initial += uint32(b)
		}
	}
	for initial > 0xffff {
		initial = initial>>16 + initial&0xffff
	}
	return ^uint16(initial)
}
func checksumGROTestPacket(p []byte) {
	p[10], p[11], p[36], p[37] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(p[10:12], referenceIPChecksum(p[:20], 0))
	sum := uint32(len(p) - 20 + 6)
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	binary.BigEndian.PutUint16(p[36:38], referenceIPChecksum(p[20:], sum))
}

func TestGROChecksumMatchesIndependentScalarAtEveryLength(t *testing.T) {
	for _, pattern := range []byte{0, 0xff, 0x55, 0x81, 0x42} {
		data := make([]byte, 1501)
		for i := range data {
			data[i] = pattern
			if pattern == 0x42 {
				data[i] = byte(i*73 + 91)
			}
		}
		for length := 0; length <= 1500; length++ {
			for _, initial := range []uint32{0, 1, 0xffff, 0x12345678, 0xffffffff} {
				// Reduce the reference's initial value before summing, so its
				// deliberately simple 32-bit scalar accumulator cannot wrap.
				seed := initial>>16 + initial&0xffff
				want := referenceIPChecksum(data[1:1+length], seed)
				if got := ^groFold(groSum(data[1:1+length], initial)); got != want {
					t.Fatalf("checksum mismatch: pattern=%x length=%d initial=%x got=%x want=%x", pattern, length, initial, got, want)
				}
			}
		}
	}
}
func groTestPackets(n, payload int) [][]byte {
	packets := make([][]byte, n)
	seq := uint32(0xfffffff0) // include modulo-2^32 sequence adjacency
	for i := range packets {
		p := make([]byte, 52+payload)
		p[0], p[8], p[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		binary.BigEndian.PutUint16(p[4:6], uint16(i))
		p[6] = 0x40
		copy(p[12:20], []byte{10, 79, 0, 2, 10, 79, 0, 1})
		binary.BigEndian.PutUint16(p[20:22], 8000)
		binary.BigEndian.PutUint16(p[22:24], 40000)
		binary.BigEndian.PutUint32(p[24:28], seq)
		binary.BigEndian.PutUint32(p[28:32], 123)
		p[32], p[33], p[34], p[35] = 0x80, 0x10, 0x40, 0
		copy(p[40:52], []byte{1, 1, 8, 10, 0, 0, 0, 3, 0, 0, 0, 2})
		for j := 52; j < len(p); j++ {
			p[j] = byte(i*17 + j)
		}
		checksumGROTestPacket(p)
		packets[i] = p
		seq += uint32(payload)
	}
	return packets
}
func groWorkspace() [][]byte {
	bufs := make([][]byte, reliableBatchPackets)
	for i := range bufs {
		bufs[i] = make([]byte, 65545)
	}
	return bufs
}

func TestTCPGROPreservesSegmentsChecksumsAndBoundaries(t *testing.T) {
	for _, name := range []string{"ordered", "distinct-timestamps", "odd-payload", "PSH", "PSH-first", "timestamp", "ACK", "window", "short-tail", "short-middle"} {
		t.Run(name, func(t *testing.T) {
			payload := 1228
			if name == "odd-payload" {
				payload--
			}
			packets := groTestPackets(12, payload)
			wantGroups := 1
			switch name {
			case "PSH":
				packets[4][33] |= 8
				wantGroups = 2
			case "PSH-first":
				packets[0][33] |= 8
				wantGroups = 2
			case "distinct-timestamps":
				for i, p := range packets {
					p[47] = byte(i)
				}
				wantGroups = len(packets)
			case "timestamp":
				for _, p := range packets[4:] {
					p[47]++
				}
				wantGroups = 2
			case "ACK":
				for _, p := range packets[4:] {
					p[31]++
				}
				wantGroups = 2
			case "window":
				for _, p := range packets[4:] {
					p[35]++
				}
				wantGroups = 2
			case "short-tail":
				packets[11] = packets[11][:100]
				binary.BigEndian.PutUint16(packets[11][2:4], 100)
			case "short-middle":
				packets[4] = packets[4][:100]
				binary.BigEndian.PutUint16(packets[4][2:4], 100)
				wantGroups = 2
			}
			seq := uint32(0xfffffff0)
			for _, p := range packets {
				binary.BigEndian.PutUint32(p[24:28], seq)
				seq += uint32(len(p) - 52)
				checksumGROTestPacket(p)
			}
			before := make([][]byte, len(packets))
			for i, p := range packets {
				before[i] = bytes.Clone(p)
			}
			workspace := groWorkspace()
			groups, ok := prepareTCPGRO(packets, workspace)
			if !ok || groups != wantGroups {
				t.Fatal("unexpected grouping", groups, ok)
			}
			at := 0
			for _, group := range workspace[:groups] {
				if group[0] == 0 {
					if !bytes.Equal(group[10:], before[at]) {
						t.Fatal("changed unmerged packet")
					}
					at++
					continue
				}
				if group[0] != 1 || group[1] != 1 || binary.NativeEndian.Uint16(group[6:8]) != 20 || binary.NativeEndian.Uint16(group[8:10]) != 16 {
					t.Fatal("wrong checksum/GSO metadata")
				}
				p := group[10:]
				h := int(binary.NativeEndian.Uint16(group[2:4]))
				segment := int(binary.NativeEndian.Uint16(group[4:6]))
				seq, id := binary.BigEndian.Uint32(p[24:28]), binary.BigEndian.Uint16(p[4:6])
				for start := h; start < len(p); start += segment {
					end := min(start+segment, len(p))
					out := append(bytes.Clone(p[:h]), p[start:end]...)
					binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
					binary.BigEndian.PutUint16(out[4:6], id)
					binary.BigEndian.PutUint32(out[24:28], seq)
					if end != len(p) {
						out[33] &^= 8
					}
					checksumGROTestPacket(out)
					if !bytes.Equal(out, before[at]) {
						t.Fatal("segmentation changed original packet", at)
					}
					at++
					seq += uint32(end - start)
					id++
				}
			}
			if at != len(packets) {
				t.Fatal("lost segment")
			}
			for i, p := range packets {
				if !bytes.Equal(p, before[i]) {
					t.Fatal("modified borrowed input")
				}
			}
		})
	}
}

func TestTCPGROPreflightFallsBackWithoutDelivery(t *testing.T) {
	for _, reason := range []string{"checksum", "IP-checksum", "fragment", "reorder", "flow", "SYN", "FIN", "ECN", "header"} {
		t.Run(reason, func(t *testing.T) {
			packets := groTestPackets(3, 128)
			p := packets[2]
			switch reason {
			case "checksum":
				p[90]++
			case "IP-checksum":
				p[10]++
			case "fragment":
				p[6] |= 0x20
			case "reorder":
				p[27]++
			case "flow":
				p[23]++
			case "SYN":
				p[33] |= 2
			case "FIN":
				p[33] |= 1
			case "ECN":
				p[33] |= 0x40
			case "header":
				p[32] = 0xf0
				packets[2] = p[:45]
			}
			workspace := groWorkspace()
			if _, ok := prepareTCPGRO(packets, workspace); ok {
				t.Fatal("accepted unsupported or invalid packet")
			}
			for _, buf := range workspace {
				if !bytes.Equal(buf, make([]byte, len(buf))) {
					t.Fatal("preflight mutated workspace before fallback")
				}
			}
		})
	}
}

func TestTCPGROAdapterCountsLogicalPacketsAndReportsClosedFile(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "tun")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	dev := newLinuxGSOTUN(&fakeLinuxGSO{file: file})
	packets := groTestPackets(12, 1228)
	if n, err := dev.WritePackets(packets); n != 12 || err != nil {
		t.Fatal(n, err)
	}
	stat, _ := file.Stat()
	if stat.Size() != 10+52+12*1228 {
		t.Fatal("did not use merged output", stat.Size())
	}
	file.Close()
	if n, err := dev.WritePackets(packets); n != 0 || err == nil {
		t.Fatal("write failure hidden", n, err)
	}
}

func TestTCPGROInvalidTailFallsBackExactlyOnce(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "tun-fallback")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	packets := groTestPackets(3, 128)
	packets[2][90] ^= 1 // the first two packets are mergeable, the last is corrupt
	before := make([][]byte, len(packets))
	want := 0
	for i, p := range packets {
		before[i] = bytes.Clone(p)
		want += len(p) + 10
	}
	dev := newLinuxGSOTUN(&fakeLinuxGSO{file: file})
	if n, err := dev.WritePackets(packets); err != nil || n != len(packets) {
		t.Fatal("fallback failed", n, err)
	}
	stat, _ := file.Stat()
	if stat.Size() != int64(want) {
		t.Fatal("fallback duplicated or partially merged a burst", stat.Size(), want)
	}
	for i, p := range packets {
		if !bytes.Equal(p, before[i]) {
			t.Fatal("fallback changed borrowed input")
		}
	}
}

func BenchmarkTCPGROPrepare(b *testing.B) {
	packets, workspace := groTestPackets(12, 1228), groWorkspace()
	b.ReportAllocs()
	b.SetBytes(12 * 1280)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := prepareTCPGRO(packets, workspace); !ok {
			b.Fatal("fast path rejected")
		}
	}
}

func TestInterleavedGRO(t *testing.T) {
	a, b := groTestPackets(4, 1200), groTestPackets(4, 1200)
	var packets [][]byte
	for i, p := range b {
		p[23]++
		checksumGROTestPacket(p)
		packets = append(packets, a[i], p)
	}
	workspace := groWorkspace()
	if n, ok := prepareInterleavedGRO(packets, workspace); !ok || n != 2 {
		t.Fatal(n, ok)
	}
	for i, flow := range [][][]byte{a, b} {
		want := groWorkspace()
		if n, ok := prepareTCPGRO(flow, want); !ok || n != 1 || !bytes.Equal(want[0], workspace[i]) {
			t.Fatal("incorrect flow", i)
		}
	}
	b[2][100] ^= 1
	if _, ok := prepareInterleavedGRO(packets, workspace); ok {
		t.Fatal("corruption accepted")
	}
	b[2][100] ^= 1
	packets[1], packets[3] = packets[3], packets[1]
	if _, ok := prepareInterleavedGRO(packets, workspace); ok {
		t.Fatal("out of order")
	}
	b[2][23]++
	checksumGROTestPacket(b[2])
	if _, ok := prepareInterleavedGRO(packets, workspace); ok {
		t.Fatal("third flow")
	}
}
