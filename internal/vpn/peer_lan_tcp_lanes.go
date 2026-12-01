package vpn

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

func sameLaneHost(a, b net.Addr) bool {
	x, _, e := net.SplitHostPort(a.String())
	y, _, f := net.SplitHostPort(b.String())
	ip, ee := netip.ParseAddr(x)
	jp, ff := netip.ParseAddr(y)
	return e == nil && f == nil && ee == nil && ff == nil && ip.Unmap() == jp.Unmap()
}

func (m *peerClient) negotiateExtraLANTCP(parent context.Context, control controlChannel, i *iceSession, base net.Conn, listener net.Listener, dial func(context.Context) (net.Conn, error), secret string, count int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	control.SetDeadline(time.Now().Add(4 * time.Second))
	defer control.SetDeadline(time.Time{})
	lanes := [4]net.Conn{base}
	mask := uint8(1)
	closeAll := func() {
		for _, c := range lanes {
			if c != nil {
				c.Close()
			}
		}
	}
	if listener != nil {
		if bounded, ok := listener.(interface{ SetDeadline(time.Time) error }); ok {
			bounded.SetDeadline(deadline)
		}
		stop := context.AfterFunc(ctx, func() { listener.Close() })
		defer stop()
		for attempts, received := 0, 1; attempts < 8 && received < count; attempts++ {
			raw, err := listener.Accept()
			if err != nil {
				break
			}
			if !sameLaneHost(raw.RemoteAddr(), base.RemoteAddr()) {
				raw.Close()
				continue
			}
			raw.SetDeadline(deadline)
			secured := tls.Server(raw, peerDataTLS(m.cert, i.d.Key, false))
			token := make([]byte, 65)
			if secured.HandshakeContext(ctx) != nil {
				raw.Close()
				continue
			}
			if _, err = io.ReadFull(secured, token); err != nil || !hmac.Equal(token[:64], []byte(secret)) {
				raw.Close()
				continue
			}
			index := int(token[64])
			if index < 1 || index >= count || lanes[index] != nil {
				raw.Close()
				continue
			}
			secured.SetDeadline(time.Time{})
			lanes[index] = secured
			mask |= 1 << index
			received++
		}
	} else if dial != nil {
		for index := 1; index < count; index++ {
			raw, err := dial(ctx)
			if err != nil {
				continue
			}
			raw.SetDeadline(deadline)
			secured := tls.Client(raw, peerDataTLS(m.cert, i.d.Key, true))
			token := append([]byte(secret), byte(index))
			if secured.HandshakeContext(ctx) != nil {
				raw.Close()
				continue
			}
			if err = writeFullLane(secured, token); err != nil {
				raw.Close()
				continue
			}
			secured.SetDeadline(time.Time{})
			lanes[index] = secured
			mask |= 1 << index
		}
	}
	local := peerMessage{Kind: "data-lanes-result", TCPDataLaneMask: mask}
	var remote peerMessage
	var err error
	if listener != nil {
		err = readJSON(control, &remote)
		if err == nil {
			err = writeJSON(control, local)
		}
	} else {
		err = writeJSON(control, local)
		if err == nil {
			err = readJSON(control, &remote)
		}
	}
	if err != nil {
		closeAll()
		return nil, err
	}
	if remote.Kind != "data-lanes-result" || remote.TCPDataLaneMask&1 == 0 || remote.TCPDataLaneMask&^uint8((1<<count)-1) != 0 {
		closeAll()
		return nil, errors.New("invalid TLS lane agreement")
	}
	var agreed []net.Conn
	for index, c := range lanes {
		if c == nil {
			continue
		}
		if mask&remote.TCPDataLaneMask&(1<<index) == 0 {
			c.Close()
			continue
		}
		agreed = append(agreed, c)
	}
	if len(agreed) == 1 {
		return base, nil
	}
	return newStripedConn(agreed), nil
}

func writeFullLane(w io.Writer, b []byte) error { return writeAllStriped(w, b) }
