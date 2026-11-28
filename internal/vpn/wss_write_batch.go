package vpn

import (
	"bufio"
	"errors"
	"net"
	"net/http"
)

// Install the plaintext batch writer after HTTP/TLS negotiation. The upgrade
// response is written normally; only complete VPN scheduler writes are batched.
type wssBatchHijacker struct {
	http.ResponseWriter
	batch *tlsWriteBatchConn
}

func (w *wssBatchHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("VPN WSS requires HTTP hijacking")
	}
	conn, rw, err := h.Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.batch = &tlsWriteBatchConn{Conn: conn}
	return w.batch, rw, nil
}
