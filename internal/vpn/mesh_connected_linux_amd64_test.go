package vpn

import (
	"errors"
	ip4 "golang.org/x/net/ipv4"
	"net"
	"testing"
	"time"
)

func TestMeshConnectedSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		u.SetReadDeadline(time.Now().Add(2 * time.Second))
		return u
	}
	peer, other := listen(), listen()
	addr := peer.LocalAddr().(*net.UDPAddr)
	u, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := meshFastSocket(u).(*meshSocketReader)
	s := &meshBatchSocket{UDPConn: u, reader: r, peer: addr}
	bad := other.LocalAddr().(*net.UDPAddr)
	if _, e := s.WriteTo([]byte{0}, bad); !errors.Is(e, net.ErrWriteToConnected) {
		t.Fatal(e)
	}
	if _, _, e := s.WriteMsgUDP([]byte{0}, nil, bad); !errors.Is(e, net.ErrWriteToConnected) {
		t.Fatal(e)
	}
	if _, e := s.WriteTo([]byte{1}, addr); e != nil {
		t.Fatal(e)
	}
	var b [16]byte
	if n, e := peer.Read(b[:]); e != nil || n != 1 || b[0] != 1 {
		t.Fatal(n, b, e)
	}
	if _, e := other.WriteTo([]byte{2}, u.LocalAddr()); e != nil {
		t.Fatal(e)
	}
	var ms [4]ip4.Message
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 32)}
		ms[i].OOB = make([]byte, 64)
	}
	for i := byte(3); i < 8; i++ {
		if _, e := peer.WriteTo([]byte{i}, u.LocalAddr()); e != nil {
			t.Fatal(e)
		}
		if n, e := s.ReadBatch(ms[:], 0); e != nil || n != 1 || ms[0].N != 1 || ms[0].Buffers[0][0] != i || ms[0].Addr != r.peer {
			t.Fatal(n, e, ms[0])
		}
	}
}

func TestMeshIsolatedBurst(t *testing.T) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	peer, err := net.DialUDP("udp4", nil, u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	u.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := meshFastSocket(u).(*meshSocketReader)
	var ms [4]ip4.Message
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 32)}
		ms[i].OOB = make([]byte, 64)
	}

	for i := 0; i <= 4; i++ {
		if _, err := peer.Write(make([]byte, i)); err != nil {
			t.Fatal(err)
		}
	}
	if n, e := r.ReadBatch(ms[:1], 0); e != nil || n != 1 || ms[0].N != 0 || ms[0].Addr.String() != peer.LocalAddr().String() {
		t.Fatal(n, e, ms[0])
	}
	if n, e := r.ReadBatch(ms[:], 0); e != nil || n != 4 {
		t.Fatal(n, e)
	}
	for i := range ms {
		if ms[i].N != i+1 {
			t.Fatal(i, ms[i].N)
		}
	}
}

func TestMeshDedicatedTOS(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	listener := &meshBatchSocket{UDPConn: recv}
	if listener.EnableMeshECT0() {
		t.Fatal("listener opted into per-peer marking")
	}
	for _, tos := range []int{0, 32} {
		dst := recv.LocalAddr().(*net.UDPAddr)
		c, err := net.DialUDP("udp4", nil, dst)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		sock := ip4.NewConn(c)
		if err = sock.SetTOS(tos); err != nil {
			t.Fatal(err)
		}
		dial := &meshBatchSocket{UDPConn: c, peer: dst}
		if dial.EnableMeshECT0() != (tos == 0) {
			t.Fatal("invalid opt-in", tos)
		}
		want := tos
		if tos == 0 {
			want = 2
		}
		if got, err := sock.TOS(); err != nil || got != want {
			t.Fatal(got, want, err)
		}
	}
}
