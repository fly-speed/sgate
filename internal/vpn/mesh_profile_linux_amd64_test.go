//go:build meshdiag

package vpn

import (
	"encoding/binary"
	ip4 "golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"net"
	"testing"
	"time"
)

func TestMeshArrivalBins(t *testing.T) {
	b := make([]byte, unix.CmsgSpace(16))
	binary.LittleEndian.PutUint64(b, uint64(unix.CmsgLen(16)))
	binary.LittleEndian.PutUint32(b[8:], unix.SOL_SOCKET)
	binary.LittleEndian.PutUint32(b[12:], unix.SCM_TIMESTAMPNS)
	binary.LittleEndian.PutUint64(b[16:], 1)
	for delay, want := range map[int64]int{-1: 9, 0: 0, 50000: 0, 50001: 1, 10000000: 6, 50000000: 7, 50000001: 8} {
		if got := meshArrivalBin(b, 1e9+delay); got != want {
			t.Fatal(delay, got)
		}
	}
	if meshArrivalBin(b[:22], 1e9) != 9 || meshArrivalBin(nil, 1e9) != 9 {
		t.Fatal("missing control data")
	}
}

func TestMeshArrivalSocket(t *testing.T) {
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r := meshFastSocket(s).(*meshSocketReader)
	tx, e := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Close()
	start := meshReceiveSnapshot()
	if _, e = tx.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	s.SetReadDeadline(time.Now().Add(time.Second))
	m := []ip4.Message{{Buffers: [][]byte{make([]byte, 16)}, OOB: make([]byte, 128)}}
	if n, e := r.ReadBatch(m, 0); e != nil || n != 1 || m[0].N != 1 {
		t.Fatal(n, e)
	}
	end := meshReceiveSnapshot()
	var valid uint64
	for i := 0; i < 9; i++ {
		valid += end.Listener[i] - start.Listener[i]
	}
	if valid != 1 || end.Dialer != start.Dialer || end.SingleCalls <= start.SingleCalls || end.SinglePackets != start.SinglePackets+1 || end.ReceiveCalls != start.ReceiveCalls {
		t.Fatal(start, end)
	}
}
