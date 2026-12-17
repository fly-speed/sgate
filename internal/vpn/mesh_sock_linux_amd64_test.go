package vpn

import (
	"errors"
	ip4 "golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"net"
	"os"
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
