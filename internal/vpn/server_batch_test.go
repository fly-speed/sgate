package vpn

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type captureBatchDevice struct {
	*memoryDevice
	batches   [][][]byte
	completed int
	writeErr  error
}

func (d *captureBatchDevice) WritePackets(packets [][]byte) (int, error) {
	batch := make([][]byte, len(packets))
	for i, p := range packets {
		batch[i] = append([]byte(nil), p...)
	}
	d.batches = append(d.batches, batch)
	if d.writeErr != nil {
		return d.completed, d.writeErr
	}
	return len(packets), nil
}
func TestServerBatchValidatesEveryPacketBeforeTUNAndCountsIPBytes(t *testing.T) {
	dev := &captureBatchDevice{memoryDevice: newMemoryDevice()}
	defer dev.Close()
	live, _ := NewLiveSettings(LiveConfig{})
	stats := &Stats{}
	s := &Server{dev: dev, cfg: Config{MTU: 1500, Network: netip.MustParsePrefix("10.77.0.0/24"), Live: live, Stats: stats}, peers: make(map[netip.Addr]*peer)}
	p := &peer{ip: netip.MustParseAddr("10.77.0.2")}
	packet := func(src, dst string) []byte { return ipPacket(src, dst, 60) }
	first, last := packet("10.77.0.2", "10.77.0.1"), packet("10.77.0.2", "8.8.8.8")
	batch := [][]byte{first, packet("10.77.0.99", "10.77.0.1"), packet("10.77.0.2", "10.77.0.3"), packet("10.77.0.2", "192.168.1.1"), packet("10.77.0.2", "127.0.0.1"), last}
	if err := s.receivePackets(p, batch, nil); err != nil {
		t.Fatal(err)
	}
	if len(dev.batches) != 1 || len(dev.batches[0]) != 2 || !bytes.Equal(dev.batches[0][0], first) || !bytes.Equal(dev.batches[0][1], last) {
		t.Fatal("policy bypass or reordered batch")
	}
	if stats.Snapshot().RX != 120 || p.trafficRX.Load() != 120 || stats.Snapshot().Drops != 4 {
		t.Fatal("incorrect IP counters", stats.Snapshot())
	}
	target := &peer{ip: netip.MustParseAddr("10.77.0.3"), queue: newPacketQueue(0)}
	s.peers[target.ip] = target
	policy := live.Snapshot()
	policy.AllowClientToClient = true
	live.Update(policy)
	forwarded := packet("10.77.0.2", "10.77.0.3")
	if err := s.receivePackets(p, [][]byte{forwarded, last}, nil); err != nil {
		t.Fatal(err)
	}
	if len(dev.batches) != 2 || len(dev.batches[1]) != 1 || !bytes.Equal(target.queue.pop(time.Now(), stats), forwarded) {
		t.Fatal("client switching entered host TUN batch")
	}
	p.accountRevoked.Store(true)
	if err := s.receivePackets(p, [][]byte{last}, nil); !errors.Is(err, net.ErrClosed) || len(dev.batches) != 2 {
		t.Fatal("revoked account wrote TUN", err)
	}
}
func TestServerBatchPartialWriteCountsOnlyCompletedPackets(t *testing.T) {
	dev := &captureBatchDevice{memoryDevice: newMemoryDevice(), completed: 1, writeErr: io.ErrClosedPipe}
	defer dev.Close()
	live, _ := NewLiveSettings(LiveConfig{})
	stats := &Stats{}
	s := &Server{dev: dev, cfg: Config{MTU: 1500, Network: netip.MustParsePrefix("10.77.0.0/24"), Live: live, Stats: stats}}
	p := &peer{ip: netip.MustParseAddr("10.77.0.2")}
	packets := [][]byte{ipPacket("10.77.0.2", "10.77.0.1", 60), ipPacket("10.77.0.2", "10.77.0.1", 100)}
	if err := s.receivePackets(p, packets, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if stats.Snapshot().RX != 60 || p.trafficRX.Load() != 60 {
		t.Fatal("counted failed packet")
	}
	dev.completed = 3
	if err := s.receivePackets(p, packets, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("invalid completion count accepted", err)
	}
}
func TestReliableReceiveBatchDrainsWithoutWaitingAndCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &recordConnection{ctx: ctx, packets: make(chan []byte, 4)}
	for i := 0; i < 3; i++ {
		c.packets <- []byte{byte(i)}
	}
	var storage [2][]byte
	packets, err := c.receiveDatagrams(ctx, storage[:0])
	if err != nil || len(packets) != 2 || packets[0][0] != 0 || packets[1][0] != 1 {
		t.Fatal("batch reordered", err)
	}
	packets, err = c.receiveDatagrams(ctx, storage[:0])
	if err != nil || len(packets) != 1 || packets[0][0] != 2 {
		t.Fatal("batch waited for new data", err)
	}
	cancel()
	if _, err := c.receiveDatagrams(ctx, storage[:0]); err != context.Canceled {
		t.Fatal(err)
	}
}
func TestRecordReaderFlushesBeforePartialNextRecordAndControl(t *testing.T) {
	a, b := net.Pipe()
	c := newRecordConnection(a)
	defer c.CloseWithError(0, "done")
	defer b.Close()
	packet := queuePacket(1000, 60)
	first := appendRecord(nil, recordIP, packet)
	// The second record's body is deliberately withheld. The first packet must
	// be delivered before readRecords can complete that next body.
	prefix := append(append([]byte(nil), first...), recordIP, 0, 60)
	prefix = append(prefix, packet[:7]...)
	sent := make(chan error, 1)
	go func() { _, err := b.Write(prefix); sent <- err }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := c.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(got[2:], packet) {
		t.Fatal("packet delayed behind partial record", err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	tail := append(append([]byte(nil), packet[7:]...), recordControl, 0, 1, 42)
	go func() { _, err := b.Write(tail); sent <- err }()
	got, err = c.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(got[2:], packet) {
		t.Fatal("second packet lost", err)
	}
	var control [1]byte
	c.control.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(c.control, control[:]); err != nil || control[0] != 42 {
		t.Fatal("control interleaved or blocked", err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestPeerReceiveBatchDropsMalformedDatagramAndContinues(t *testing.T) {
	a, b := net.Pipe()
	conn := newRecordConnection(a)
	defer b.Close()
	live, _ := NewLiveSettings(LiveConfig{})
	stats := &Stats{}
	p := &peer{conn: conn, control: conn.control, queue: newPacketQueue(0)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	received := make(chan []byte, 1)
	go func() {
		done <- p.run(ctx, Config{MTU: 1500, Stats: stats, Live: live}, nil, func(packets [][]byte) error {
			for _, p := range packets {
				received <- append([]byte(nil), p...)
			}
			return nil
		})
	}()
	defer func() {
		cancel()
		b.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("receive worker leaked")
		}
	}()
	packet := queuePacket(1000, 60)
	wire := appendRecord(nil, recordPacket, []byte{0})
	wire = appendRecord(wire, recordIP, packet)
	sent := make(chan error, 1)
	go func() { _, err := b.Write(wire); sent <- err }()
	select {
	case got := <-received:
		if !bytes.Equal(got, packet) {
			t.Fatal("wrong packet")
		}
	case <-time.After(time.Second):
		t.Fatal("malformed datagram terminated batch processing")
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if stats.Snapshot().Drops != 1 {
		t.Fatal("malformed record not counted")
	}
}
