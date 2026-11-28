package vpn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestTLSWriteBatchBoundsFlushesAndHandlesShortWrites(t *testing.T) {
	raw := &captureRecordConn{maxWrite: 7}
	c := &tlsWriteBatchConn{Conn: raw}
	c.begin()
	want := bytes.Repeat([]byte{8}, 200)
	if n, err := c.Write(want); n != len(want) || err != nil {
		t.Fatal(n, err)
	}
	if raw.writes != 0 {
		t.Fatal("flushed before scheduler write ended")
	}
	if err := c.end(false); err != nil || !bytes.Equal(raw.data.Bytes(), want) {
		t.Fatal("short write lost data", err)
	}
	raw.data.Reset()
	c.begin()
	big := bytes.Repeat([]byte{7}, 64*1024)
	c.Write(big)
	c.Write([]byte{6})
	if len(c.buffer) > 64*1024 {
		t.Fatal("unbounded buffer")
	}
	if err := c.end(false); err != nil || raw.data.Len() != len(big)+1 {
		t.Fatal("bounded flush lost data", err)
	}
	c.begin()
	c.Write([]byte{1})
	before := raw.data.Len()
	c.end(true)
	if raw.data.Len() != before || len(c.buffer) != 0 {
		t.Fatal("abort wrote stale data")
	}
}

type failingBatchConn struct{ net.Conn }

func (failingBatchConn) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestTLSWriteBatchPropagatesFlushFailure(t *testing.T) {
	c := &tlsWriteBatchConn{Conn: failingBatchConn{}}
	c.begin()
	c.Write([]byte{1})
	if err := c.end(false); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

func TestTLSBatchBothDirectionsKeepOldWSSMessageLimitAndCertificateValidation(t *testing.T) {
	accepted := make(chan *websocketConn, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker := &wssBatchHijacker{ResponseWriter: w}
		ws, err := (&websocket.Upgrader{Subprotocols: []string{Protocol}}).Upgrade(hijacker, r, nil)
		if err == nil {
			ws.SetReadLimit(8192)
			accepted <- &websocketConn{Conn: ws, batch: hijacker.batch}
		}
	}))
	defer server.Close()
	address := server.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := dialConnection(ctx, Config{Transport: "wss", Address: address, TLS: &tls.Config{}}); err == nil {
		conn.CloseWithError(0, "invalid trust")
		t.Fatal("untrusted certificate accepted")
	}
	conn, err := dialConnection(ctx, Config{Transport: "wss", Address: address, TLS: &tls.Config{RootCAs: testCertificatePool(server.Certificate())}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "done")
	ws := <-accepted
	defer ws.Close()
	ws.UnderlyingConn().SetDeadline(time.Now().Add(5 * time.Second))
	records := conn.(*recordConnection)
	var packets [][]byte
	for i := 0; i < 12; i++ {
		packets = append(packets, queuePacket(uint16(1000+i), 1280))
	}
	if err := records.sendIPs(packets); err != nil {
		t.Fatal(err)
	}
	var wire []byte
	for len(wire) < 12*1283 {
		kind, frame, err := ws.ReadMessage()
		if err != nil {
			t.Fatal("old WSS reader rejected message", err)
		}
		if kind != websocket.BinaryMessage || len(frame) > 8192 {
			t.Fatal("old WSS limit exceeded")
		}
		wire = append(wire, frame...)
	}
	reader := bytes.NewReader(wire)
	for _, want := range packets {
		got, err := readLegacyIP(reader)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("old IP decoder rejected batch", err)
		}
	}
	serverRecords := &recordConnection{raw: ws, ctx: context.Background(), writeBatchBytes: reliableTLSBatchBytes}
	if err := serverRecords.sendIPs(packets); err != nil {
		t.Fatal(err)
	}
	for _, want := range packets {
		got, err := conn.ReceiveDatagram(ctx)
		if err != nil || len(got) < 2 || !bytes.Equal(got[2:], want) {
			t.Fatal("old message limits failed in reverse direction", err)
		}
	}

}

func testCertificatePool(cert *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}

func TestWSSBatchHijackerRejectsUnsupportedWriter(t *testing.T) {
	if _, _, err := (&wssBatchHijacker{ResponseWriter: httptest.NewRecorder()}).Hijack(); err == nil {
		t.Fatal("non-hijacking writer accepted")
	}
}
