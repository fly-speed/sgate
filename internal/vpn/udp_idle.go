package vpn

import (
	"errors"
	"net"
	"time"
)

// Refresh the application's idle deadline only after its previous timer
// expires. Last-successful-read semantics apply equally to both read APIs.
type udpIdleReader struct {
	conn     net.Conn
	idle     time.Duration
	lastRead time.Time
}

func (r *udpIdleReader) prepare() error {
	if r.lastRead.IsZero() {
		r.lastRead = time.Now()
		return r.conn.SetReadDeadline(r.lastRead.Add(r.idle))
	}
	return nil
}
func (r *udpIdleReader) after(n int, err error) (bool, error) {
	now := time.Now()
	var timeout net.Error
	if n > 0 {
		r.lastRead = now
		// A batch may contain authenticated records followed by expiration of
		// the old idle timer. Deliver that prefix and renew the timer instead
		// of closing an active VPN at the deadline boundary.
		if errors.As(err, &timeout) && timeout.Timeout() {
			return false, r.conn.SetReadDeadline(now.Add(r.idle))
		}
		return false, err
	}
	if !errors.As(err, &timeout) || !timeout.Timeout() || !now.Before(r.lastRead.Add(r.idle)) {
		return false, err
	}
	err = r.conn.SetReadDeadline(r.lastRead.Add(r.idle))
	return err == nil, err
}
func (r *udpIdleReader) Read(p []byte) (int, error) {
	if err := r.prepare(); err != nil {
		return 0, err
	}
	for {
		n, err := r.conn.Read(p)
		retry, err := r.after(n, err)
		if !retry {
			return n, err
		}
	}
}

// ReadDatagram transfers the DTLS decoder's owned application record. It does
// not expose the underlying socket's reused ciphertext or GRO storage.
func (r *udpIdleReader) ReadDatagram() ([]byte, error) {
	reader, ok := r.conn.(interface{ ReadDatagram() ([]byte, error) })
	if !ok {
		return nil, errors.New("DTLS owned-datagram reader unavailable")
	}
	if err := r.prepare(); err != nil {
		return nil, err
	}
	for {
		p, err := reader.ReadDatagram()
		retry, err := r.after(len(p), err)
		if !retry {
			return p, err
		}
	}
}

func (r *udpIdleReader) ReadDatagrams(dst [][]byte) ([][]byte, error) {
	reader, ok := r.conn.(interface {
		ReadDatagrams([][]byte) ([][]byte, error)
	})
	if !ok {
		p, err := r.ReadDatagram()
		if err != nil {
			return nil, err
		}
		return append(dst[:0], p), nil
	}
	if err := r.prepare(); err != nil {
		return nil, err
	}
	for {
		p, err := reader.ReadDatagrams(dst)
		retry, err := r.after(len(p), err)
		if !retry {
			return p, err
		}
	}
}
