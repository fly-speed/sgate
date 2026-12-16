package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestQUICBatchDrainsQueuedDatagramsWithoutWaiting(t *testing.T) {
	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	serverTLS := seed.TLS.Clone()
	serverTLS.NextProtos = []string{Protocol}
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sender, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{RootCAs: testCertificatePool(seed.Certificate()), NextProtos: []string{Protocol}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.CloseWithError(0, "")
	receiver, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.CloseWithError(0, "")
	var reusable [3]byte
	for i := 0; i < 24; i++ {
		reusable = [3]byte{byte(i), 17, 33}
		if err := sender.SendDatagram(reusable[:]); err != nil {
			t.Fatal(err)
		}
		clear(reusable[:]) // pin the copy-before-return contract used by pooling
	}
	// Let the actual library queue fill, then pin its queue-before-context
	// behavior explicitly. No production batching uses this delay.
	time.Sleep(50 * time.Millisecond)
	first, err := receiver.ReceiveDatagram(quicDrainContext)
	if err != nil || len(first) != 3 || first[0] != 0 {
		t.Fatal("quic-go queue probing contract changed", first, err)
	}
	c := quicConnection{receiver}
	var storage [32][]byte
	at := 1
	for at < 24 {
		limit := 3
		if at > 6 {
			limit = len(storage)
		}
		batch, err := c.receiveDatagrams(ctx, storage[:0:limit])
		if err != nil || len(batch) == 0 || len(batch) > min(limit, reliableBatchPackets) {
			t.Fatal("invalid receive burst", len(batch), err)
		}
		for _, p := range batch {
			if len(p) != 3 || p[0] != byte(at) || p[1] != 17 || p[2] != 33 {
				t.Fatal("datagram lost or reordered", at, p)
			}
			at++
		}
	}
	// An empty queue must not cause a batching timer or leave an extra worker.
	short, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	if _, err := c.receiveDatagrams(short, storage[:0]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err := c.receiveDatagrams(ctx, nil); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	stopped, stopNow := context.WithCancel(ctx)
	stopNow()
	if _, err := c.receiveDatagrams(stopped, storage[:0]); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// quic-go v0.54 delivers queued DATAGRAMs before consulting the waiting context.
// An already cancelled context therefore probes its existing receive queue
// without a timer, extra goroutine or waiting for another flow. Keep the real
// QUIC regression test when upgrading that dependency.
var quicDrainContext = func() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}()
