package vpn

import (
	"bytes"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"testing"
)

func TestMeshHostNonblocking(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	d := newLinuxGSOTUN(&fakeLinuxGSO{file: w})
	p := smallPacket("10.77.1.1", "10.77.3.1")
	packets := [][]byte{p, p}
	d.shortWriter.nonblock = true
	if d.tryMeshHost(packets) != 0 {
		t.Fatal("cold writer")
	}
	d.writer, err = w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	d.writeMu.Lock()
	if d.tryMeshHost(packets) != 0 {
		t.Fatal("busy writer")
	}
	d.writeMu.Unlock()
	if d.tryMeshHost(packets) != 2 {
		t.Fatal("not written")
	}
	for i := 0; i < 2; i++ {
		v := make([]byte, len(p)+10)
		if _, err := io.ReadFull(r, v); err != nil || !bytes.Equal(v[10:], p) {
			t.Fatal("bad packet")
		}
	}
	err = d.writer.Control(func(fd uintptr) {
		flags, e := unix.FcntlInt(fd, unix.F_GETFL, 0)
		if e != nil || flags&unix.O_NONBLOCK == 0 {
			t.Fatal("blocking pipe")
		}
		var data [4096]byte
		for {
			if _, e := unix.Write(int(fd), data[:]); e == unix.EAGAIN {
				break
			} else if e != nil {
				t.Fatal(e)
			}
		}
	})
	if err != nil || d.tryMeshHost(packets) != 0 || d.shortWriter.packets != nil {
		t.Fatal("blocked writer")
	}
}
