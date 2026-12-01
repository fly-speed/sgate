package vpn

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type idleBatchConn struct {
	net.Conn
	deadline time.Time
	reads    int
}

func (c *idleBatchConn) SetReadDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *idleBatchConn) ReadDatagrams(dst [][]byte) ([][]byte, error) {
	c.reads++
	if c.reads == 1 {
		return append(dst, []byte("authenticated prefix")), os.ErrDeadlineExceeded
	}
	return append(dst, []byte("next record")), nil
}

func TestUDPIdleBatchDeadlineKeepsActiveConnection(t *testing.T) {
	c := &idleBatchConn{}
	r := udpIdleReader{conn: c, idle: time.Minute}
	var storage [16][]byte
	before := time.Now()
	batch, err := r.ReadDatagrams(storage[:0])
	if err != nil || len(batch) != 1 || string(batch[0]) != "authenticated prefix" {
		t.Fatalf("active batch was truncated by old idle timer: %q, %v", batch, err)
	}
	if c.deadline.Before(before.Add(r.idle)) {
		t.Fatal("idle deadline was not renewed")
	}
	batch, err = r.ReadDatagrams(storage[:0])
	if err != nil || len(batch) != 1 || string(batch[0]) != "next record" {
		t.Fatal("connection did not remain readable", batch, err)
	}
	if _, err = r.after(1, io.EOF); !errors.Is(err, io.EOF) {
		t.Fatal("remote close was suppressed", err)
	}
	r.lastRead = time.Now().Add(-2 * r.idle)
	if retry, err := r.after(0, os.ErrDeadlineExceeded); retry || err == nil {
		t.Fatal("actual idle expiration was suppressed")
	}
}
