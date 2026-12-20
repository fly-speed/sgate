package vpn

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestMeshDownloadAcceptedTCPInfo(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := newTLSReceiveListener(ln).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := &recordConnection{raw: &bufferedConnection{Conn: tls.Server(raw, &tls.Config{})}}
	now := time.Now()
	if sample := meshTCPSample(conn, now); sample.at != now {
		t.Fatal("TCP_INFO unavailable on wrapped accepted socket")
	}
	if meshTCPSample(&recordConnection{}, now).at != (time.Time{}) {
		t.Fatal("unexpected sample")
	}
}
