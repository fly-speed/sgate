package vpn

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/quic-go/quic-go"
)

// Only the primary VPN transport negotiates this stream. Overlay links and
// direct peers use their own stream limits and wire formats.
const interactiveCapability = ":interactive-v1"

func vpnQUICConfig(stats *Stats) *quic.Config {
	cfg := quicConfig(stats)
	cfg.MaxIncomingUniStreams = 1
	// Leave the existing control stream its full window even if the new
	// receive stream is stalled.
	cfg.InitialConnectionReceiveWindow = 2 * cfg.InitialStreamReceiveWindow
	cfg.MaxConnectionReceiveWindow = 2 * cfg.MaxStreamReceiveWindow
	return cfg
}

// Restrict reliable delivery to ICMP and conventional UDP DNS. In particular,
// leave real-time UDP, inner TCP and raw path quality probes on DATAGRAM.
func interactiveIP(p []byte) bool {
	if len(p) < 28 || (p[9] != 1 && p[9] != 17) || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
		return false
	}
	off := int(p[0]&15) * 4
	if off < 20 || len(p) < off+8 {
		return false
	}
	return p[9] == 1 || binary.BigEndian.Uint16(p[off:]) == 53 || binary.BigEndian.Uint16(p[off+2:]) == 53
}

type interactiveQueue struct {
	frames chan []byte
	// Only the existing send worker touches the rate limiter.
	next time.Time
}

// Bound the extra buffering to eight packets and admit 32 packets/s with
// a burst of eight. Overflow stays on the original best-effort path.
func (q *interactiveQueue) enqueue(packet []byte, now time.Time) bool {
	if q.next.Before(now) {
		q.next = now
	}
	if q.next.Sub(now) > 7*(time.Second/32) || len(q.frames) == cap(q.frames) {
		return false
	}
	frame := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(frame, uint16(len(packet)))
	copy(frame[2:], packet)
	q.frames <- frame
	q.next = q.next.Add(time.Second / 32)
	return true
}

func (q *interactiveQueue) write(ctx context.Context, c *quic.Conn, stats *Stats) error {
	stream, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case frame := <-q.frames:
			if _, err = stream.Write(frame); err != nil {
				return err
			}
			stats.interactiveTX.Add(1)
		}
	}
}

func readInteractive(r io.Reader, mtu int, deliver func([]byte) error) error {
	var size [2]byte
	buf := make([]byte, mtu)
	for {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n > mtu || n < 28 {
			return errors.New("invalid interactive VPN record length")
		}
		p := buf[:n:n]
		if _, err := io.ReadFull(r, p); err != nil {
			return err
		}
		if _, _, valid := ipv4(p, mtu); !valid || !interactiveIP(p) {
			return errors.New("invalid interactive VPN packet")
		}
		if err := deliver(p); err != nil {
			return err
		}
	}
}
