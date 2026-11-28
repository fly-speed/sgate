package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

type batchTestDevice struct {
	*memoryDevice
	calls int
}

func (d *batchTestDevice) ReadPackets(buffers [][]byte) (int, error) {
	d.calls++
	// Every read must restore all reusable buffers to their full length.
	for _, b := range buffers {
		if len(b) != 65535 {
			return 0, io.ErrShortBuffer
		}
	}
	copy(buffers[0], []byte{1, 2, 3})
	buffers[0] = buffers[0][:3]
	copy(buffers[1], []byte{4, 5})
	buffers[1] = buffers[1][:2]
	if d.calls == 2 {
		return 2, io.EOF
	}
	return 2, nil
}
func TestDevicePacketReaderBatchBuffersAndTrailingError(t *testing.T) {
	dev := &batchTestDevice{memoryDevice: newMemoryDevice()}
	defer dev.Close()
	r := newDevicePacketReader(dev)
	for i := 0; i < 2; i++ {
		packets, err := r.read()
		if err != nil || len(packets) != 2 || !bytes.Equal(packets[0], []byte{1, 2, 3}) || !bytes.Equal(packets[1], []byte{4, 5}) {
			t.Fatal("batch lost boundaries or reused shortened buffers", err)
		}
	}
	if _, err := r.read(); err != io.EOF || dev.calls != 2 {
		t.Fatal("trailing error was not deferred", err)
	}
}
func TestDevicePacketReaderSingleDeviceFallback(t *testing.T) {
	dev := newMemoryDevice()
	defer dev.Close()
	packet := queuePacket(1000, 1280)
	dev.out <- packet
	r := newDevicePacketReader(dev)
	packets, err := r.read()
	if err != nil || len(packets) != 1 || !bytes.Equal(packets[0], packet) || len(r.buffers) != 1 {
		t.Fatal("single-device fallback changed", err)
	}
}
func TestVPNQueuePublishesBurstWithOwnershipAndFairness(t *testing.T) {
	q, s := newPacketQueue(0), &Stats{}
	packets := [][]byte{queuePacket(1000, 1280), queuePacket(1000, 1280), queuePacket(2000, 60)}
	q.pushBatch(packets, time.Now(), s)
	for _, p := range packets {
		p[24] = 99
	}
	found := false
	for i := 0; i < 3; i++ {
		p := q.pop(time.Now(), s)
		if p[24] != 0 {
			t.Fatal("burst aliases read buffer")
		}
		if binary.BigEndian.Uint16(p[20:22]) == 2000 {
			found = true
		}
	}
	if !found || q.len() != 0 || s.Snapshot().Drops != 0 {
		t.Fatal("burst changed queue accounting")
	}
}

func TestReliableIngressBackpressureKeepsBoundsAndShortFlowFairness(t *testing.T) {
	q, s := newPacketQueue(0), &Stats{}
	for i := 0; i < queueSize; i++ {
		q.push(queuePacket(1000, 1280), time.Now(), s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- q.pushReliableBatch(ctx, context.Background(), [][]byte{queuePacket(2000, 60)}, s) }()
	// Synchronize on the producer actually enabling admission notifications.
	await(t, "ingress waiting for space", func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.space != nil })
	select {
	case <-done:
		t.Fatal("full queue did not apply backpressure")
	default:
	}
	q.pop(time.Now(), s)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("ingress did not wake")
	}
	found := false
	for i := 0; i < 3; i++ {
		if binary.BigEndian.Uint16(q.pop(time.Now(), s)[20:22]) == 2000 {
			found = true
			break
		}
	}
	if !found || s.Snapshot().QueueOverflow != 0 || s.Snapshot().QueuePeak != queueSize {
		t.Fatal("backpressure lost fairness or capacity", s.Snapshot())
	}
}
func TestReliableIngressUnblocksOnShutdownAndReconnect(t *testing.T) {
	for _, cancelSession := range []bool{false, true} {
		q, s := newPacketQueue(0), &Stats{}
		for i := 0; i < queueSize; i++ {
			q.push(queuePacket(1000, 1280), time.Now(), s)
		}
		ctx, cancel := context.WithCancel(context.Background())
		session, closeSession := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- q.pushReliableBatch(ctx, session, [][]byte{queuePacket(2000, 60)}, s) }()
		await(t, "blocked reliable ingress", func() bool { q.mu.Lock(); defer q.mu.Unlock(); return q.space != nil })
		if cancelSession {
			closeSession()
		} else {
			cancel()
		}
		select {
		case err := <-done:
			if err != context.Canceled {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("ingress leaked on close")
		}
		cancel()
		closeSession()
		if q.len() != queueSize || s.Snapshot().QueueOverflow != 0 || s.Snapshot().Drops != 1 {
			t.Fatal("bad canceled admission accounting", s.Snapshot())
		}
	}
}
