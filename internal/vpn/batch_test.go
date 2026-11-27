package vpn

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type captureRecordConn struct {
	net.Conn
	data     bytes.Buffer
	writes   int
	maxWrite int
}

func (c *captureRecordConn) Write(p []byte) (int, error) {
	c.writes++
	if c.maxWrite > 0 && len(p) > c.maxWrite {
		p = p[:c.maxWrite]
	}
	return c.data.Write(p)
}

// Decode independently with the original v1 header/length rules. No new batch
// type, length field or message-boundary convention may be needed by old peers.
func readLegacyIP(r io.Reader) ([]byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[1:]))
	if header[0] != 6 || n < 20 || n > 1500 {
		return nil, fmt.Errorf("invalid legacy IP header %v", header)
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return p, err
}

func TestReliableBatchLegacyWireAndSizeLimit(t *testing.T) {
	packets := make([][]byte, 0, 6)
	for i := 0; i < 5; i++ {
		packets = append(packets, queuePacket(1000, 1500))
	}
	packets = append(packets, queuePacket(2000, 674)) // exactly 8192 wire bytes
	for _, shortWrite := range []int{0, 7} {
		t.Run(fmt.Sprintf("shortWrite%d", shortWrite), func(t *testing.T) {
			raw := &captureRecordConn{maxWrite: shortWrite}
			c := &recordConnection{raw: raw, ctx: context.Background()}
			if err := c.sendIPs(packets); err != nil {
				t.Fatal(err)
			}
			if raw.data.Len() != 8192 {
				t.Fatal("wrong wire size", raw.data.Len())
			}
			if shortWrite == 0 && raw.writes != 1 {
				t.Fatal("batch was not a single write", raw.writes)
			}
			for _, want := range packets {
				got, err := readLegacyIP(&raw.data)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("legacy decode failed", err)
				}
			}
			if raw.data.Len() != 0 {
				t.Fatal("trailing data")
			}
			writes := raw.writes
			if err := c.sendIPs(append(packets, make([]byte, 20))); err == nil || raw.writes != writes {
				t.Fatal("oversized batch was written")
			}
			for _, n := range []int{0, 19, 1501} {
				if err := c.sendIPs([][]byte{make([]byte, n)}); err == nil || raw.writes != writes {
					t.Fatal("invalid packet was written", n)
				}
			}
			if err := c.sendIPs(nil); err != nil || raw.writes != writes {
				t.Fatal("empty batch wrote data", err)
			}
		})
	}
}

func testWSSPair(tb testing.TB) (net.Conn, net.Conn) {
	tb.Helper()
	accepted := make(chan *websocket.Conn, 1)
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096}).Upgrade(w, r, nil)
		if err == nil {
			ws.SetReadLimit(8192)
			accepted <- ws
		}
	}))
	tb.Cleanup(web.Close)
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // local test certificate
	client, _, err := dialer.Dial("wss"+web.URL[5:], nil)
	if err != nil {
		tb.Fatal(err)
	}
	client.SetReadLimit(8192)
	tb.Cleanup(func() { client.Close() })
	select {
	case server := <-accepted:
		tb.Cleanup(func() { server.Close() })
		deadline := time.Now().Add(30 * time.Second)
		client.UnderlyingConn().SetDeadline(deadline)
		server.UnderlyingConn().SetDeadline(deadline)
		return &websocketConn{Conn: client}, &websocketConn{Conn: server}
	case <-time.After(5 * time.Second):
		tb.Fatal("WSS upgrade timed out")
		return nil, nil
	}
}

func TestReliableBatchWSSLegacyReaderBothDirections(t *testing.T) {
	for _, direction := range []string{"client-send", "server-send"} {
		t.Run(direction, func(t *testing.T) {
			writer, reader := testWSSPair(t)
			if direction == "server-send" {
				writer, reader = reader, writer
			}
			c := &recordConnection{raw: writer, ctx: context.Background()}
			// A small record after a full-sized batch exercises WSS EOF/message
			// transitions, the client's default 4096-byte frame buffer and masking.
			batch := [][]byte{}
			for i := 0; i < 5; i++ {
				batch = append(batch, queuePacket(uint16(1000+i), 1500))
			}
			batch = append(batch, queuePacket(2000, 674))
			if err := c.sendIPs(batch); err != nil {
				t.Fatal(err)
			}
			single := queuePacket(3000, 60)
			if err := c.sendIP(single); err != nil {
				t.Fatal(err)
			}
			for _, want := range append(batch, single) {
				got, err := readLegacyIP(reader)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("old reader rejected WSS batch", err)
				}
			}
		})
	}
}

func TestReliableBatchNewReaderAcceptsLegacyAndBatchedRecords(t *testing.T) {
	a, b := net.Pipe()
	c := newRecordConnection(a)
	defer c.CloseWithError(0, "done")
	defer b.Close()
	want := [][]byte{queuePacket(1000, 1500), queuePacket(2000, 60), queuePacket(3000, 1280)}
	done := make(chan error, 1)
	go func() {
		// One standalone old-style record, followed by two coalesced records.
		for _, batch := range [][][]byte{want[:1], want[1:]} {
			wire := []byte{}
			for _, p := range batch {
				wire = append(wire, 6, byte(len(p)>>8), byte(len(p)))
				wire = append(wire, p...)
			}
			if _, err := b.Write(wire); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	retained := [][]byte{}
	for _, p := range want {
		got, err := c.ReceiveDatagram(ctx)
		if err != nil || len(got) != len(p)+2 || !bytes.Equal(got[:2], []byte{2, 0}) || !bytes.Equal(got[2:], p) {
			t.Fatal("bad IP record", err)
		}
		retained = append(retained, got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i, got := range retained {
		if !bytes.Equal(got[2:], want[i]) {
			t.Fatal("receive buffers alias")
		}
	}
}

func TestReliableBatchShutdownUnblocksCongestedWriter(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newRecordConnection(a)
	done := make(chan error, 1)
	go func() { done <- c.sendIPs([][]byte{queuePacket(1000, 1500), queuePacket(2000, 1500)}) }()
	stopped := make(chan struct{})
	go func() { c.CloseWithError(0, "stop"); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("batch blocked shutdown")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked batch unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("batch writer leaked")
	}
}

type observedRecordConn struct {
	net.Conn
	writes chan int
}

func (c *observedRecordConn) Write(p []byte) (int, error) {
	c.writes <- len(p)
	return c.Conn.Write(p)
}

func TestReliablePeerBatchesQueuedPacketsAndSendsSingleImmediately(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	observed := &observedRecordConn{Conn: a, writes: make(chan int, 32)}
	conn := newRecordConnection(observed)
	stats := &Stats{}
	live, err := NewLiveSettings(LiveConfig{})
	if err != nil {
		t.Fatal(err)
	}
	p := &peer{conn: conn, control: conn.control, queue: newPacketQueue(0)}
	cfg := Config{MTU: 1500, Stats: stats, Live: live, server: true, Network: netip.MustParsePrefix("10.77.0.0/24")}
	now := time.Now()
	want := [][]byte{}
	for i := 0; i < 6; i++ {
		packet := queuePacket(1000, 1280)
		copy(packet[12:16], []byte{10, 77, 0, 1})
		packet[24] = byte(i)
		p.queue.push(packet, now, stats)
		want = append(want, packet)
	}
	// A forbidden private source in the same scheduler batch must still be
	// filtered; batching must never bypass per-packet server policy.
	denied := queuePacket(3000, 60)
	copy(denied[12:16], []byte{192, 168, 1, 20})
	p.queue.push(denied, now, stats)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, cfg, func([]byte) error { return nil }) }()
	defer func() {
		cancel()
		b.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("peer did not stop")
		}
	}()
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	for _, packet := range want {
		got, err := readLegacyIP(b)
		if err != nil || !bytes.Equal(got, packet) {
			t.Fatal("peer reordered batch", err)
		}
	}
	if size := <-observed.writes; size != 6*(1280+3) {
		t.Fatal("peer did not coalesce queued records", size)
	}
	single := queuePacket(2000, 60)
	copy(single[12:16], []byte{10, 77, 0, 1})
	p.enqueue(single, stats)
	got, err := readLegacyIP(b)
	if err != nil || !bytes.Equal(got, single) {
		t.Fatal("single packet waited for a batch", err)
	}
	if size := <-observed.writes; size != 63 {
		t.Fatal("unexpected single write", size)
	}
	await(t, "batch byte accounting", func() bool { return stats.Snapshot().TX == 6*1280+60 })
	if p.trafficTX.Load() != 6*1280+60 || stats.Snapshot().Drops != 1 {
		t.Fatal("batch accounting changed")
	}
}

type failedRecordConn struct {
	net.Conn
	err error
}

func (c failedRecordConn) Write([]byte) (int, error) { return 0, c.err }

func TestReliableBatchWriteFailureAndCancellation(t *testing.T) {
	for _, failure := range []error{nil, io.ErrUnexpectedEOF} {
		a, b := net.Pipe()
		c := newRecordConnection(failedRecordConn{Conn: a, err: failure})
		err := c.sendIPs([][]byte{queuePacket(1000, 60)})
		want := failure
		if want == nil {
			want = io.ErrNoProgress
		}
		if !errors.Is(err, want) || c.Context().Err() == nil {
			t.Fatal("failed batch did not terminate connection", err)
		}
		b.Close()
		c.CloseWithError(0, "done")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw := &captureRecordConn{}
	c := &recordConnection{raw: raw, ctx: ctx}
	if err := c.sendIPs([][]byte{queuePacket(1000, 60)}); err == nil || raw.writes != 0 {
		t.Fatal("canceled batch was written")
	}
}

func TestReliableBatchAndControlWritesDoNotInterleave(t *testing.T) {
	a, b := net.Pipe()
	c := newRecordConnection(a)
	defer c.CloseWithError(0, "done")
	defer b.Close()
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 2)
	packets := [][]byte{queuePacket(1000, 1280), queuePacket(1000, 1280), queuePacket(1000, 1280)}
	go func() {
		for i := 0; i < 50; i++ {
			if err := c.sendIPs(packets); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() {
		for i := 0; i < 50; i++ {
			if err := c.write(recordControl, []byte("control")); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for ipRecords, controls := 0, 0; ipRecords+controls < 200; {
		var header [3]byte
		if _, err := io.ReadFull(b, header[:]); err != nil {
			t.Fatal(err)
		}
		n := int(binary.BigEndian.Uint16(header[1:]))
		if n > 1500 {
			t.Fatal("interleaved record header", header)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(b, payload); err != nil {
			t.Fatal(err)
		}
		switch header[0] {
		case recordIP:
			if !bytes.Equal(payload, packets[0]) {
				t.Fatal("IP buffer overwritten")
			}
			ipRecords++
		case recordControl:
			if ipRecords%3 != 0 || string(payload) != "control" {
				t.Fatal("control interleaved inside a batch")
			}
			controls++
		default:
			t.Fatal("unexpected record", header)
		}
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
