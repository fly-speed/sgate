package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

type meshRepairTestStream struct {
	controlChannel
	buf           bytes.Buffer
	short, closed bool
}

func (s *meshRepairTestStream) Write(p []byte) (int, error) {
	if s.short {
		return 1, io.ErrShortWrite
	}
	return s.buf.Write(p)
}
func (*meshRepairTestStream) SetWriteDeadline(time.Time) error { return nil }
func (s *meshRepairTestStream) Close() error                   { s.closed = true; return nil }

func TestMeshReliableRepair(t *testing.T) {
	for _, mode := range []string{"ok", "revoked", "short", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			stream := new(meshRepairTestStream)
			stream.short = mode == "short"
			h := &meshHistory{requests: make(chan meshGap, 4)}
			if mode != "legacy" {
				h.reliable = stream
			}
			c := new(smallCapture)
			l := &overlayLink{history: h, conn: c, meshQUIC: new(meshQUICMetrics)}
			l.meshQUIC.cwnd.Store(65536)
			var sender meshSmallSender
			now := time.Now()
			for i := 0; i < 2; i++ {
				p := smallPacket("10.77.1.1", "10.77.2.1")
				p[28] = byte(i)
				if _, err := sender.send(l, [][]byte{p}, now); err != nil {
					t.Fatal(err)
				}
			}
			for i := 1; i <= 3; i++ {
				if i == 2 && mode == "revoked" {
					l.allow = func([]byte) bool { return false }
				}
				h.requests <- meshGap{1, 2}
				h.retry(l, now.Add(time.Duration(i)*100*time.Millisecond))
				if i == 1 && (len(c.frames) != 3 || stream.buf.Len() != 0) {
					t.Fatal("first retry must use datagram")
				}
			}
			want := 3
			if mode == "short" || mode == "legacy" {
				want++
			}
			if len(c.frames) != want || stream.closed != stream.short {
				t.Fatal(len(c.frames), stream.closed)
			}
			var w meshSmallWindow
			n := 0
			readMeshRepairs(&stream.buf, func(group [][]byte) {
				got, ok := w.decode(group[0], 1280, nil, l.meshQUIC)
				if !ok || len(got) != 2 || got[0][28] != 0 || got[1][28] != 1 {
					t.Fatal("invalid pair")
				}
				n++
			})
			if (mode == "ok") != (n == 1) || uint64(n) != l.meshQUIC.gapReliable.Load() {
				t.Fatal(n)
			}
			if n > 0 {
				for _, f := range c.frames {
					if got, ok := w.decode(f, 1280, nil, l.meshQUIC); !ok || len(got) != 0 {
						t.Fatal("late duplicate")
					}
				}
			}
		})
	}
}
func TestMeshReliableRepairFraming(t *testing.T) {
	for _, n := range []int{0, meshSmallHeader, meshSmallHeader + 1, meshSmallMax, meshSmallMax + 1} {
		b := make([]byte, 2+n)
		binary.BigEndian.PutUint16(b, uint16(n))
		if n > 0 {
			b[2] = meshGapType
		}
		readMeshRepairs(bytes.NewReader(b), func([][]byte) { t.Fatal("unexpected type") })
		if n > 0 {
			b[2] = meshSmallType
			readMeshRepairs(bytes.NewReader(b[:len(b)-1]), func([][]byte) { t.Fatal("truncated") })
			if n <= meshSmallHeader || n > meshSmallMax {
				readMeshRepairs(bytes.NewReader(b), func([][]byte) { t.Fatal("bound") })
			}
		}
	}
}
func TestMeshReliableRepairQUIC(t *testing.T) {
	nodes, _, dev := meshFixture(t, 2, false, "quic")
	r, ok := nodes[0].mesh.route(nodes[1].cfg.Mesh.ID)
	if !ok || r.link.repairStream == nil {
		t.Fatal("not negotiated")
	}
	h := &meshHistory{reliable: r.link.repairStream}
	p := smallPacket(nodes[0].cfg.gateway().String(), nodes[1].cfg.gateway().String())
	frame := make([]byte, meshSmallHeader)
	frame[0] = meshSmallType
	binary.BigEndian.PutUint64(frame[2:], 1)
	frame = append(frame, p...)
	if !h.sendReliable(frame) {
		t.Fatal("reliable write")
	}
	receivePacket(t, dev[1], p)
	if err := r.link.conn.SendDatagram(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dev[1].in:
		t.Fatal("duplicate")
	case <-time.After(80 * time.Millisecond):
	}
}

// Drop the original frames and every requested DATAGRAM repair. Keep
// the feedback path and the independent reliable stream working.
func TestMeshReliableRepairRepeatedLoss(t *testing.T) {
	for _, reliable := range []bool{false, true} {
		c := new(smallCapture)
		stream := new(meshRepairTestStream)
		h := &meshHistory{requests: make(chan meshGap, 4)}
		if reliable {
			h.reliable = stream
		}
		l := &overlayLink{conn: c, history: h, meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
		l.meshQUIC.cwnd.Store(65536)
		l.meshQUIC.rtt.Store(50000)
		var s meshSmallSender
		var w meshSmallWindow
		start := time.Unix(100, 0)
		due := map[int][][]byte{}
		seen := map[byte]bool{}
		for i := 0; i < 150; i++ {
			now := start.Add(time.Duration(i) * 10 * time.Millisecond)
			for _, req := range due[i] {
				h.request(req)
			}
			p := smallPacket("10.77.1.1", "10.77.2.1")
			p[28] = byte(i)
			c.frames = nil
			if _, err := s.send(l, [][]byte{p}, now); err != nil {
				t.Fatal(err)
			}
			consume := func(frames [][]byte) {
				for _, frame := range frames {
					packets, ok := w.decode(frame, 1280, nil, l.meshQUIC)
					if !ok {
						t.Fatal("invalid frame")
					}
					for _, p := range packets {
						if seen[p[28]] {
							t.Fatal("duplicate")
						}
						seen[p[28]] = true
					}
					w.feedbackAt(l, now)
					for len(l.probes) > 0 {
						due[i+5] = append(due[i+5], <-l.probes)
					}
				}
			}
			if i < 20 || i >= 38 {
				consume(c.frames[:1])
			}
			readMeshRepairs(&stream.buf, consume)
		}
		t.Logf("reliable=%t delivered=%d/150 final_stream_records=%d", reliable, len(seen), l.meshQUIC.gapReliable.Load())
		if reliable && len(seen) != 150 || !reliable && len(seen) != 132 {
			t.Fatal("unexpected delivery")
		}
	}
}

func TestMeshReliableRepairPressure(t *testing.T) {
	for _, tc := range []struct {
		cwnd, flight             uint64
		age                      time.Duration
		wantStream, wantDatagram bool
	}{
		{3209, 1100, time.Millisecond, true, false},
		{3209, 3285, time.Millisecond, false, false},
		{3209, 1100, time.Second, false, true},
		{38400, 1100, time.Millisecond, false, true},
	} {
		m := new(meshQUICMetrics)
		now := time.Unix(100, 0)
		m.cwnd.Store(tc.cwnd)
		m.inflight.Store(tc.flight)
		m.lastLoss.Store(now.Add(-tc.age).UnixNano())
		c := new(smallCapture)
		stream := new(meshRepairTestStream)
		h := &meshHistory{requests: make(chan meshGap, 1), reliable: stream}
		l := &overlayLink{conn: c, history: h, meshQUIC: m}
		var s meshSmallSender
		if _, err := s.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
			t.Fatal(err)
		}
		h.requests <- meshGap{1, 1}
		h.retry(l, now)
		if (stream.buf.Len() > 0) != tc.wantStream || (len(c.frames) > 1) != tc.wantDatagram {
			t.Fatal(tc)
		}
		if !tc.wantStream && !tc.wantDatagram {
			m.inflight.Store(0)
			h.retry(l, now.Add(time.Millisecond))
			if stream.buf.Len() == 0 {
				t.Fatal("lost deferred repair")
			}
		}
	}
}

type meshRejectedDatagram struct{ connection }

func (meshRejectedDatagram) SendDatagram([]byte) error { return io.ErrShortWrite }

func TestMeshReliableRepairRejected(t *testing.T) {
	for _, closed := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		stream := new(meshRepairTestStream)
		h := &meshHistory{reliable: stream, requests: make(chan meshGap, 1)}
		l := &overlayLink{ctx: ctx, conn: new(smallCapture), history: h, meshQUIC: new(meshQUICMetrics)}
		l.meshQUIC.cwnd.Store(65536)
		var sender meshSmallSender
		now := time.Now()
		if _, err := sender.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
			cancel()
			t.Fatal(err)
		}
		if closed {
			cancel()
		}
		l.conn = meshRejectedDatagram{}
		h.requests <- meshGap{1, 1}
		h.retry(l, now.Add(time.Millisecond))
		cancel()
		if (stream.buf.Len() > 0) == closed || (l.meshQUIC.gapRetries.Load() == 1) == closed || l.meshQUIC.gapReliable.Load() != l.meshQUIC.gapRetries.Load() {
			t.Fatal(closed, stream.buf.Len())
		}
	}
}

func TestMeshRejectedRetryBound(t *testing.T) {
	for _, mode := range []string{"recover", "reject", "cancel", "revoke", "expired"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := new(smallCapture)
			h := &meshHistory{requests: make(chan meshGap, 1)}
			l := &overlayLink{ctx: ctx, conn: c, history: h, meshQUIC: new(meshQUICMetrics)}
			l.meshQUIC.cwnd.Store(65536)
			var sender meshSmallSender
			now := time.Now()
			if _, err := sender.send(l, [][]byte{smallPacket("10.77.1.1", "10.77.2.1")}, now); err != nil {
				t.Fatal(err)
			}
			l.conn = meshRejectedDatagram{}
			h.requests <- meshGap{1, 1}
			h.retry(l, now.Add(time.Millisecond))
			if !h.busy() || l.meshQUIC.gapRetries.Load() != 0 {
				t.Fatal("lost pending repair or counted local failure as sent")
			}
			l.conn = c
			h.retry(l, now.Add(2*time.Millisecond))
			if len(c.frames) != 1 {
				t.Fatal("unpaced retry")
			}
			next := now.Add(7 * time.Millisecond)
			switch mode {
			case "reject":
				l.conn = meshRejectedDatagram{}
			case "cancel":
				cancel()
			case "revoke":
				l.allow = func([]byte) bool { return false }
			case "expired":
				next = now.Add(2 * time.Second)
			}
			h.retry(l, next)
			want := 0
			if mode == "recover" {
				want = 1
			}
			if h.busy() || len(c.frames) != 1+want || l.meshQUIC.gapRetries.Load() != uint64(want) {
				t.Fatal("unexpected retry", len(c.frames), h.pending)
			}
		})
	}
}
