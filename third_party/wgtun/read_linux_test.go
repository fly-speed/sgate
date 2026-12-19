package tun

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestPollReader(t *testing.T) {
	f, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer f.Close()
	var r pollReader
	r.init(f)
	if r.raw == nil {
		t.Fatal("nonblocking pipe expected")
	}
	var b [10]byte
	if _, e := w.Write([]byte("hello")); e != nil {
		t.Fatal(e)
	}
	if n, e := r.read(f, b[:]); n != 5 || e != nil || string(b[:n]) != "hello" {
		t.Fatal(n, e)
	}
	f.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err = r.read(f, b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	f.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, e := r.read(f, b[:]); done <- e }()
	time.Sleep(10 * time.Millisecond)
	f.Close()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("closed read")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked after close")
	}
}

func TestVirtioReadBorrowed(t *testing.T) {
	f, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	defer w.Close()
	tun := &NativeTun{tunFile: f, vnetHdr: true}
	tun.reader.init(f)
	frame := make([]byte, virtioNetHdrLen+92)
	h := virtioNetHdr{flags: 1, csumStart: 20, csumOffset: 6}
	if err := h.encode(frame); err != nil {
		t.Fatal(err)
	}
	frame[virtioNetHdrLen] = 0x45
	sizes := make([]int, 1)
	buf := [][]byte{make([]byte, 128)}
	if _, err = w.Write(frame); err != nil {
		t.Fatal(err)
	}
	n, v, err := tun.ReadBorrowed(buf, sizes)
	if n != 1 || err != nil || len(v) != 92 || cap(v) != 92 || sizes[0] != 92 || &v[0] != &tun.readBuff[virtioNetHdrLen] || buf[0][0] != 0 || v[26] != 255 || v[27] != 255 {
		t.Fatal("bad borrowed checksum or ownership", n, err)
	}
	want := string(v)
	if _, err = w.Write(frame); err != nil {
		t.Fatal(err)
	}
	n, err = tun.Read(buf, sizes, 5)
	if err != nil || n != 1 || string(buf[0][5:5+sizes[0]]) != want {
		t.Fatal("ordinary read changed", err)
	}
}
