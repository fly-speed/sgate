package vpn

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestMeshSparseBound(t *testing.T) {
	stream := new(meshRepairTestStream)
	w := meshSparseWriter{stream: stream}
	var r meshRepairSender
	p := smallPacket("10.77.1.1", "10.77.2.1")
	now := time.Now()
	for i := 0; i < 6; i++ {
		if i == 5 {
			now = now.Add(40 * time.Millisecond)
		}
		ok, e := w.send(p, &r, now, nil)
		if e != nil || ok != (i != 4) {
			t.Fatalf("packet %d sent=%v err=%v", i, ok, e)
		}
	}
	frames := bytes.Clone(stream.buf.Bytes())
	count := 0
	readMeshSparse(bytes.NewReader(frames), func(b [][]byte) {
		if len(b) != 1 || !bytes.Equal(b[0][headerSize:], p) {
			t.Fatal("bad IP")
		}
		count++
	})
	if count != 5 || r.seq != 5 {
		t.Fatalf("%d records seq=%d", count, r.seq)
	}
	for _, offset := range []int{0, 1, 2, 3, 4, 12, 14, 15, 16, 18, 22, 25} {
		bad := bytes.Clone(frames)
		bad[offset] ^= 0xff
		readMeshSparse(bytes.NewReader(bad), func([][]byte) { t.Fatalf("accepted corruption at %d", offset) })
	}
	readMeshSparse(bytes.NewReader(frames[:headerSize+len(p)]), func([][]byte) { t.Fatal("short") })
}

type ambiguousSparseStream struct{ meshRepairTestStream }

func (s *ambiguousSparseStream) Write(b []byte) (int, error) {
	s.buf.Write(b)
	return len(b), io.ErrShortWrite
}

func TestMeshSparseFallback(t *testing.T) {
	stream := new(ambiguousSparseStream)
	w := meshSparseWriter{stream: stream}
	var r meshRepairSender
	var seen meshRepairWindow
	m := new(meshQUICMetrics)
	p := smallPacket("10.77.1.1", "10.77.2.1")
	var fallback []byte
	ok, err := w.send(p, &r, time.Now(), func(b []byte) error { fallback = bytes.Clone(b); return nil })
	if !ok || err != nil || len(fallback) == 0 || !stream.closed || w.stream != nil || seen.duplicate(fallback, m) {
		t.Fatal("fallback")
	}
	readMeshSparse(&stream.buf, func(b [][]byte) {
		if !seen.duplicate(b[0], m) {
			t.Fatal("double delivery")
		}
	})
	if m.repairDuplicates.Load() != 1 {
		t.Fatal("missing duplicate")
	}
	if ok, _ := w.send(p, &r, time.Now(), nil); ok {
		t.Fatal("stream reused")
	}
}

func TestMeshSparseQUIC(t *testing.T) {
	nodes, _, dev := meshFixture(t, 2, false, "quic")
	route, ok := nodes[0].mesh.route(nodes[1].cfg.Mesh.ID)
	if !ok || route.link.sparseStream == nil {
		t.Fatal("not negotiated")
	}
	p := smallPacket(nodes[0].cfg.gateway().String(), nodes[1].cfg.gateway().String())
	s := meshSparseWriter{stream: route.link.sparseStream}
	var repair meshRepairSender
	if sent, err := s.send(p, &repair, time.Now(), nil); err != nil || !sent {
		t.Fatal(sent, err)
	}
	receivePacket(t, dev[1], p)
	if err := route.link.conn.SendDatagram(s.buf[2 : 2+headerSize+len(p)]); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dev[1].in:
		t.Fatal("duplicate delivery")
	case <-time.After(80 * time.Millisecond):
	}
}

func TestMeshSlowGapTail(t *testing.T) {
	for _, mode := range []string{"slow", "noLoss", "stale", "full", "future", "legacy", "pto", "noAck", "unrelated", "lag", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			h := &meshHistory{reliable: new(meshRepairTestStream), witness: true}
			m := new(meshQUICMetrics)
			c := new(smallCapture)
			l := &overlayLink{history: h, conn: c, meshQUIC: m, queue: make(chan *overlayPacket, 1)}
			m.cwnd.Store(12000)
			m.acked.Store(5)
			m.latestRTT.Store(224000)
			m.timeLossAt.Store(now.Add(-220 * time.Millisecond).UnixNano())
			m.priorTimeLossAt.Store(now.Add(-260 * time.Millisecond).UnixNano())
			b := make([]byte, meshSmallHeader)
			b[0] = meshSmallType
			b = append(b, smallPacket("10.77.1.1", "10.77.3.1")...)
			h.remember(8, b, meshSmallHeader, now.Add(-480*time.Millisecond))
			h.cache[7] = meshHistoryFrame{seq: 7, when: now.Add(-490 * time.Millisecond), lastRetry: now.Add(-60 * time.Millisecond)}
			h.pending = meshGap{8, 8}
			switch mode {
			case "noLoss":
				m.priorTimeLossAt.Store(0)
			case "stale":
				h.cache[8].when = now.Add(-meshHandoverTTL)
			case "full":
				l.queue <- nil
			case "future":
				h.cache[7].lastRetry = now.Add(time.Second)
			case "legacy":
				h.witness = false
			case "pto":
				m.consecutivePTO.Store(1)
			case "noAck":
				m.lossACKs.Store(5)
			case "unrelated":
				h.cache[7].seq = 6
			case "lag":
				m.latestRTT.Store(99000)
			case "revoked":
				l.allow = func([]byte) bool { return false }
			}
			h.retry(l, now)
			if (m.gapReliable.Load() == 1) != (mode == "slow") {
				t.Fatal("wrong repair path")
			}
			if mode == "revoked" && len(c.frames) > 0 {
				t.Fatal("revoked frame resent")
			}
		})
	}
}
