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
