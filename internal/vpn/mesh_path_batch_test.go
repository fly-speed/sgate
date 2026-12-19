package vpn

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type meshCappedCapture struct {
	smallCapture
	limit   int
	rejects int
}

func (c *meshCappedCapture) SendDatagram(b []byte) error {
	if len(b) > c.limit {
		c.rejects++
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(c.limit)}
	}
	return c.smallCapture.SendDatagram(b)
}
func TestMeshPathBatch(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		enabled                bool
		mtu                    uint64
		pto                    uint32
		limit, frames, rejects int
	}{
		{"older", false, 1452, 0, 1120, 14, 0},
		{"unprobed", true, 0, 0, 1120, 14, 0},
		{"narrow", true, 1379, 0, 1120, 14, 0},
		{"large", true, 1380, 0, 1300, 12, 0},
		{"smallerPeer", true, 1452, 0, 1120, 14, 1},
		{"pto", true, 1452, 1, 1120, 14, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.mtu.Store(tc.mtu)
			m.consecutivePTO.Store(tc.pto)
			m.cwnd.Store(64000)
			c := &meshCappedCapture{limit: tc.limit}
			h := newMeshHistory(m)
			l := &overlayLink{meshQUIC: m, conn: c, history: h, wideBatch: true, pathBatch: tc.enabled}
			var packets [][]byte
			for i := 0; i < 168; i++ {
				p := smallPacket("10.77.4.1", "10.77.1.1")
				p[28] = byte(i)
				packets = append(packets, p)
			}
			now := time.Unix(999, 0)
			var s meshSmallSender
			for len(packets) > 0 {
				n, err := s.send(l, packets, now)
				if err != nil || n == 0 {
					t.Fatal(n, err)
				}
				packets = packets[n:]
			}
			if c.rejects != tc.rejects || len(c.frames) != tc.frames || m.pathFallback.Load() != uint64(tc.rejects) {
				t.Fatal(c.rejects, len(c.frames))
			}
			var w meshSmallWindow
			count := 0
			for i, f := range c.frames {
				if i == 2 {
					continue
				}
				group, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("decode")
				}
				for _, p := range group {
					if int(p[28]) != i*(168/tc.frames)+count%(168/tc.frames) {
						t.Fatal("order")
					}
					count++
				}
			}
			enqueueMeshTestGap(h, 3, 3)
			h.retry(l, now)
			if len(c.frames) != tc.frames+1 {
				t.Fatal("repair")
			}
			group, ok := w.decode(c.frames[tc.frames], 1280, nil, m)
			if !ok || len(group)+count != 168 || int(group[0][28]) != 2*(168/tc.frames) {
				t.Fatal("gap", len(group))
			}
			if repeat, _ := w.decode(c.frames[2], 1280, nil, m); len(repeat) != 0 {
				t.Fatal("duplicate")
			}
			t.Logf("168 packets: %d frames, 1 repair, %d size rejections", tc.frames, c.rejects)
		})
	}
}
