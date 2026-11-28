//go:build linux

package vpn

import (
	"bytes"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func packetSocketTUN(t *testing.T) (*TUN, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fds[0]), "batch-test")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		unix.Close(fds[1])
		t.Fatal(err)
	}
	dev := &TUN{file: file, raw: raw}
	t.Cleanup(func() { dev.Close(); unix.Close(fds[1]) })
	return dev, fds[1]
}
func TestLinuxTUNBatchDrainsReadyPacketsWithoutWaiting(t *testing.T) {
	dev, writer := packetSocketTUN(t)
	want := [][]byte{queuePacket(1000, 60), queuePacket(1000, 1280), queuePacket(2000, 1500)}
	for _, p := range want {
		if _, err := unix.Write(writer, p); err != nil {
			t.Fatal(err)
		}
	}
	r := newDevicePacketReader(dev)
	done := make(chan struct{})
	var packets [][]byte
	var err error
	go func() { packets, err = r.read(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("batch waited for a new packet")
	}
	if err != nil || len(packets) != len(want) {
		t.Fatal("ready burst not drained", len(packets), err)
	}
	for i := range want {
		if !bytes.Equal(packets[i], want[i]) {
			t.Fatal("packet boundary changed")
		}
	}
}
func TestLinuxTUNBatchWaitsForFirstPacketAndUnblocksOnClose(t *testing.T) {
	dev, writer := packetSocketTUN(t)
	r := newDevicePacketReader(dev)
	done := make(chan error, 1)
	go func() { _, err := r.read(); done <- err }()
	select {
	case err := <-done:
		t.Fatal("empty device did not wait", err)
	case <-time.After(10 * time.Millisecond):
	}
	if _, err := unix.Write(writer, queuePacket(1000, 60)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("first packet did not wake poller")
	}
	go func() { _, err := r.read(); done <- err }()
	dev.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("close not propagated", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close leaked poller")
	}
}
func TestLinuxTUNBatchStopsAtBoundAndResumes(t *testing.T) {
	dev, writer := packetSocketTUN(t)
	for i := 0; i < 20; i++ {
		p := queuePacket(1000, 60)
		p[24] = byte(i)
		if _, err := unix.Write(writer, p); err != nil {
			t.Fatal(err)
		}
	}
	r := newDevicePacketReader(dev)
	for _, want := range []int{16, 4} {
		packets, err := r.read()
		if err != nil || len(packets) != want {
			t.Fatal("wrong bounded burst", len(packets), err)
		}
	}
}
