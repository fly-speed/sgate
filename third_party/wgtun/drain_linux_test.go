// SPDX-License-Identifier: MIT
package tun

import (
	"golang.org/x/sys/unix"
	"os"
	"testing"
)

func TestCadenceReadPrefix(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	f := os.NewFile(uintptr(pair[0]), "frames")
	if err := unix.SetNonblock(pair[0], true); err != nil {
		t.Fatal(err)
	}
	dev := &NativeTun{tunFile: f, vnetHdr: true}
	defer dev.Close()
	dev.reader.init(f)
	if err := dev.EnableMeshCadence(); err != nil {
		t.Fatal(err)
	}
	dev.reader.cadence.active = true
	b := make([]byte, 102)
	b[10], b[19] = 0x45, 17
	for i := 0; i < 31; i++ {
		b[38] = byte(i)
		b[11] = 0
		if i == 26 {
			b[11] = 46 << 2
		}
		frame := b
		if i == 27 {
			frame = append(frame, make([]byte, 1300)...)
		}
		if _, err := unix.Write(pair[1], frame); err != nil {
			t.Fatal(err)
		}
	}
	bufs := make([][]byte, 24)
	sizes := make([]int, len(bufs))
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	index := 0
	for _, want := range []int{24, 2, 1, 1, 3} {
		n, v, e := dev.ReadBorrowed(bufs, sizes)
		if e != nil || n != want {
			t.Fatal(index, n, e)
		}
		for i := 0; i < n; i++ {
			p := bufs[i][:sizes[i]]
			if v != nil {
				p = v
			}
			if int(p[28]) != index || (len(p) > 280) != (index == 27) {
				t.Fatal(index, len(p), p[28])
			}
			index++
		}
	}
	if !dev.reader.cadence.drained {
		t.Fatal("missing EAGAIN")
	}
	// A failed second read must still deliver the first packet.
	for _, p := range [][]byte{b, {1, 2}} {
		if _, err := unix.Write(pair[1], p); err != nil {
			t.Fatal(err)
		}
	}
	dev.reader.cadence.drained = false
	if n, _, err := dev.ReadBorrowed(bufs, sizes); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, _, err := dev.ReadBorrowed(bufs, sizes); err == nil {
		t.Fatal("malformed header accepted")
	}
}
