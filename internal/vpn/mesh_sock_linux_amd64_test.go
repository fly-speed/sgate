package vpn

import (
	"errors"
	ip4 "golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestMeshFastSocket(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	r, ok := meshFastSocket(sock).(*meshSocketReader)
	if !ok {
		t.Fatal("no reader")
	}
	if err = r.raw.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		if err != nil {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	tx, err := net.DialUDP("udp4", nil, sock.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	ms := make([]ip4.Message, 12)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 64)}
		ms[i].OOB = make([]byte, 128)
	}
	checkReleased := func() {
		t.Helper()
		for i := range r.hdr {
			if r.hdr[i].msg.Control != nil || r.iov[i].Base != nil {
				t.Fatalf("slot %d retained caller storage", i)
			}
		}
	}
	var old net.Addr
	for _, width := range []int{4, 8, 12, 1} {
		for i := 0; i < width; i++ {
			if _, err = tx.Write([]byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
		}
		sock.SetReadDeadline(time.Now().Add(time.Second))
		n, e := r.ReadBatch(ms[:width], 0)
		checkReleased()
		if n != width || e != nil {
			t.Fatal(n, e)
		}
		for i := range ms[:n] {
			m := ms[i]
			if m.N != 1 || m.NN == 0 || m.Buffers[0][0] != byte(i) || m.Addr.String() != tx.LocalAddr().String() {
				t.Fatal(i, m.N, m.NN, m.Addr)
			}
			if m.Addr == old {
				t.Fatal("address alias")
			}
			old = m.Addr
		}
	}
	sock.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, e := r.ReadBatch(ms[:1], 0); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(e)
	}
	checkReleased()
	sock.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, err := r.ReadBatch(ms[:4], 0); done <- err }()
	time.Sleep(10 * time.Millisecond)
	sock.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("nil close error")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked after close")
	}
}

// Model the successful syscall while keeping address construction and
// descriptor management in the measured path.
type meshReturnedBatch struct {
	syscall.RawConn
	reader *meshSocketReader
	n      int
}

func (b *meshReturnedBatch) Read(func(uintptr) bool) error { b.reader.n = b.n; return nil }

func TestMeshReadBatchAllocations(t *testing.T) {
	r := new(meshSocketReader)
	b := &meshReturnedBatch{reader: r}
	r.raw = b
	ms := make([]ip4.Message, 8)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 64)}
		ms[i].OOB = make([]byte, 128)
		r.addr[i].Addr = [4]byte{192, 0, 2, byte(i + 1)}
	}
	for _, width := range []int{1, 2, 4, 8} {
		b.n = width
		alloc := testing.AllocsPerRun(500, func() {
			if n, e := r.ReadBatch(ms, 0); n != width || e != nil {
				t.Fatal(n, e)
			}
		})
		t.Logf("width=%d allocs=%g", width, alloc)
		if alloc > 1 {
			t.Errorf("%d peer addresses took %g allocations", width, alloc)
		}
	}
	saved := ms[0].Addr.(*net.UDPAddr)
	saved.IP[15] = 99
	if ms[1].Addr.(*net.UDPAddr).IP[15] != 2 {
		t.Fatal("peer storage overlapped")
	}
	if _, err := r.ReadBatch(ms, 0); err != nil || saved.IP[15] != 99 || ms[0].Addr.(*net.UDPAddr).IP[15] != 1 {
		t.Fatal("retained address mutated", err)
	}
}

// A quiet socket switches to recvmsg, but a queued burst must immediately
// restore the vector. Include a zero-length datagram and a truncated one.
func TestMeshFastSocketSparse(t *testing.T) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	r := meshFastSocket(u).(*meshSocketReader)
	if r.sparse {
		t.Fatal("experimental reads enabled by default")
	}
	r.sparse = true
	tx, err := net.DialUDP("udp4", nil, u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	ms := make([]ip4.Message, 8)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 2)}
		ms[i].OOB = make([]byte, 128)
	}
	// Inject the first datagram after the initial nonblocking attempt.
	cb := r.callback
	var writeErr error
	r.callback = func(fd uintptr) bool {
		if cb(fd) {
			return true
		}
		_, writeErr = tx.Write([]byte{9})
		return false
	}
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	for range 4 {
		if n, e := r.ReadBatch(ms, 0); e != nil || n != 1 || writeErr != nil {
			t.Fatal(n, e, writeErr)
		}
	}
	r.callback = cb
	if r.singles != 4 {
		t.Fatal("sparse samples", r.singles)
	}
	for _, b := range [][]byte{nil, {1, 2, 3}, {4}, {5}} {
		if _, e := tx.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	if n, e := r.ReadBatch(ms, 0); e != nil || n != 1 || ms[0].N != 0 || r.singles != 0 || ms[0].Addr.String() != tx.LocalAddr().String() {
		t.Fatal(n, e, r.singles, ms[0])
	}
	if n, e := r.ReadBatch(ms, 0); e != nil || n != 3 || ms[0].Flags&unix.MSG_TRUNC == 0 || ms[1].Buffers[0][0] != 4 || ms[2].Buffers[0][0] != 5 {
		t.Fatal(n, e, ms)
	}
	r.singles = 4
	if _, e := tx.Write([]byte{6, 7, 8}); e != nil {
		t.Fatal(e)
	}
	if n, e := r.ReadBatch(ms, 0); e != nil || n != 1 || ms[0].N != 2 || ms[0].Flags&unix.MSG_TRUNC == 0 {
		t.Fatal(n, e, ms[0])
	}
}
