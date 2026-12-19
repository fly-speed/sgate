package vpn

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"testing/iotest"
	"time"
)

// Frames 2..5 are missing. The first two retransmission DATAGRAMs also
// fall in the loss burst. No marker has arrived yet. Model just this first
// feedback round, including a late original after the reliable records.
func TestMeshBurstBeforeRetirement(t *testing.T) {
	for _, mode := range []string{"burst", "pair", "triple", "tail", "tail-revoked", "tail-tight", "split", "disjoint", "disjoint-revoked", "disjoint-short", "pair-no-credit", "pair-revoked", "pair-pto", "revoked", "short", "stale", "no-credit", "backlog", "no-witness", "no-progress", "pto"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			c := new(smallCapture)
			r := &meshRepairTestStream{short: mode == "short"}
			h := newMeshHistory(m)
			h.witness = mode != "no-witness"
			h.reliable = r
			l := &overlayLink{conn: c, meshQUIC: m, history: h, wideBatch: true, queue: make(chan *overlayPacket, 4)}
			var sender meshSmallSender
			var w meshSmallWindow
			now := time.Unix(800, 0)
			for seq := 1; seq <= 6; seq++ {
				p := smallPacket("10.77.3.1", "10.77.1.1")
				p[28] = byte(seq)
				var batch [12][]byte
				for i := range batch {
					batch[i] = p
				}
				if n, err := sender.send(l, batch[:], now.Add(time.Duration(seq-6)*10*time.Millisecond)); err != nil || n != 12 {
					t.Fatal(n, err)
				}
				if seq == 1 || seq == 6 {
					if g, ok := w.decode(c.frames[seq-1], 1280, nil, m); !ok || len(g) != 12 {
						t.Fatal("initial delivery")
					}
				}
			}
			h.pending = meshGap{2, 5}
			m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			m.lastLoss.Store(now.UnixNano())
			m.lossACKs.Store(8)
			m.acked.Store(12)
			switch mode {
			case "pair":
				h.pending.last = 3
			case "tail", "tail-revoked", "tail-tight":
				m.acked.Store(16)
				if mode == "tail-revoked" {
					l.allow = func(p []byte) bool { return p[28] != 4 }
				}
				if mode == "tail-tight" {
					m.inflight.Store(53000)
				}
				fallthrough
			case "triple":
				h.pending.last = 4
			case "split", "disjoint", "disjoint-revoked", "disjoint-short":
				h.pending.last = 2
				h.expires = now.Add(time.Second)
				seq := uint64(3)
				if mode != "split" {
					seq = 4
				}
				enqueueMeshTestGap(h, seq, seq)
				r.short = mode == "disjoint-short"
				if mode == "disjoint-revoked" {
					l.allow = func(p []byte) bool { return p[28] != 4 }
				}
			case "pair-no-credit":
				h.pending.last = 3
				m.inflight.Store(61000)
			case "pair-pto":
				h.pending.last = 3
				m.consecutivePTO.Store(1)
			case "pair-revoked":
				h.pending.last = 3
				fallthrough
			case "revoked":
				l.allow = func(p []byte) bool { return p[28] != 3 }
			case "stale":
				now = now.Add(210 * time.Millisecond)
			case "backlog":
				l.queue <- new(overlayPacket)
			case "no-credit":
				m.inflight.Store(61000)
			case "no-progress":
				m.acked.Store(8)
			case "pto":
				m.consecutivePTO.Store(1)
			}
			h.retry(l, now.Add(5*time.Millisecond))
			count := 0
			readMeshRepairs(&r.buf, func(group [][]byte) {
				for _, b := range group {
					g, ok := w.decode(b, 1280, nil, m)
					want := byte(count/12 + 2)
					if mode == "disjoint" && count == 12 {
						want = 4
					}
					if !ok || len(g) != 12 || g[0][28] != want {
						t.Fatal("bad retry")
					}
					count += len(g)
				}
			})
			t.Logf("first turn delivered=%d datagrams=%d", count, len(c.frames)-6)
			if mode == "tail" {
				if count != 36 || len(c.frames) != 6 || h.busy() || m.gapRetries.Load() != 3 || m.gapReliable.Load() != 3 {
					t.Fatal("incorrect triple repair")
				}
				if g, _ := w.decode(c.frames[3], 1280, nil, m); len(g) != 0 {
					t.Fatal("late duplicate")
				}
			} else if mode == "tail-revoked" || mode == "tail-tight" || mode == "burst" || mode == "pair" || mode == "triple" || mode == "split" {
				if count != 24 || len(c.frames) != 6 || h.pending.first != 4 || m.gapRetries.Load() != 2 {
					t.Fatal("missing or extra retry")
				}
				for _, b := range c.frames[1:3] {
					if g, _ := w.decode(b, 1280, nil, m); len(g) != 0 {
						t.Fatal("replayed original")
					}
				}
			} else if mode == "disjoint" {
				if count != 24 || len(c.frames) != 6 || h.busy() || m.gapRetries.Load() != 2 {
					t.Fatal("incorrect disjoint repair")
				}
			} else if count != 0 {
				t.Fatal("unsafe reliable send")
			}
			if mode == "disjoint-revoked" {
				h.retry(l, now.Add(15*time.Millisecond))
				if len(c.frames) != 7 || c.frames[6][meshSmallHeader+28] != 2 {
					t.Fatal("revoked repair")
				}
			}
			if mode == "disjoint-short" {
				if len(c.frames) != 7 || h.deferredGap != (meshGap{4, 4}) && len(h.requests) != 1 {
					t.Fatal("crossed an unrequested hole")
				}
				h.retry(l, now.Add(15*time.Millisecond))
				if len(c.frames) != 8 || c.frames[7][meshSmallHeader+28] != 4 {
					t.Fatal("lost deferred request")
				}
			}
			if mode == "pair-revoked" || mode == "revoked" {
				for _, b := range c.frames[6:] {
					if b[meshSmallHeader+28] == 3 {
						t.Fatal("sent revoked data")
					}
				}
			}
			if mode == "short" && (!r.closed || len(c.frames) != 8) {
				t.Fatal("missing fallback")
			}
		})
	}
}

func TestMeshRepairRecordsBoundaries(t *testing.T) {
	var wire bytes.Buffer
	for _, seq := range []byte{1, 2, 3, 4, 5} {
		n := meshSmallMax
		if seq == 3 {
			n = 9
		}
		frame := make([]byte, n+2)
		binary.BigEndian.PutUint16(frame, uint16(n))
		if n == 9 {
			frame[2] = meshTailType
		} else {
			frame[2] = meshSmallType
		}
		frame[len(frame)-1] = seq
		wire.Write(frame)
	}
	for _, mode := range []string{"batch", "fragments", "truncated", "eof"} {
		t.Run(mode, func(t *testing.T) {
			var src io.Reader = bytes.NewReader(wire.Bytes())
			want := []byte{1, 2, 3, 4, 5}
			switch mode {
			case "fragments":
				src = iotest.OneByteReader(src)
			case "truncated":
				src = io.LimitReader(src, int64(wire.Len()-1))
				want = want[:4]
			case "eof":
				src = iotest.DataErrReader(src)
			}
			groups := 0
			var got []byte
			readMeshRepairRecords(src, func(frames [][]byte) {
				groups++
				for _, f := range frames {
					if len(f) != meshSmallMax || cap(f) != len(f) {
						t.Fatal("frame overlaps next record")
					}
					got = append(got, f[len(f)-1])
				}
			}, func(seq uint64) { got = append(got, byte(seq)) })
			if !bytes.Equal(got, want) || mode == "batch" && groups != 2 || mode == "fragments" && groups != 4 {
				t.Fatal(got, groups)
			}
		})
	}
}

func TestMeshBurstWideHead(t *testing.T) {
	for _, mode := range []string{"burst", "single", "stale", "quiet", "no-credit", "normal", "revoked", "short"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(120, 0)
			m := new(meshQUICMetrics)
			m.cwnd.Store(64000)
			m.mtu.Store(1400)
			m.acked.Store(8)
			m.lastLoss.Store(now.UnixNano())
			if mode != "single" {
				m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			}
			if mode == "stale" {
				m.lastLoss.Store(now.Add(-210 * time.Millisecond).UnixNano())
			}
			if mode == "quiet" {
				m.lastLoss.Store(0)
			}
			if mode == "no-credit" {
				m.inflight.Store(60000)
			}
			h := newMeshHistory(m)
			h.witness = true
			r := &meshRepairTestStream{short: mode == "short"}
			h.reliable = r
			c := new(smallCapture)
			l := &overlayLink{conn: c, history: h, meshQUIC: m, wideBatch: true, pathBatch: true}
			if mode == "revoked" {
				l.allow = func([]byte) bool { return false }
			}
			f := make([]byte, meshSmallHeader)
			f[0] = meshSmallType
			binary.BigEndian.PutUint64(f[2:], 5)
			count := 14
			if mode == "normal" {
				count = 12
			}
			for i := 0; i < count; i++ {
				f = append(f, smallPacket("10.77.3.1", "10.77.4.1")...)
			}
			h.remember(5, f, meshSmallHeader, now.Add(-70*time.Millisecond))
			h.pending = meshGap{5, 5}
			h.retry(l, now)
			if mode == "burst" || mode == "single" {
				if len(c.frames) != 0 || m.gapReliable.Load() != 1 || !bytes.Equal(r.buf.Bytes()[2:], f) {
					t.Fatal("missing reliable retry")
				}
			} else if mode == "revoked" {
				if len(c.frames) != 0 || r.buf.Len() != 0 {
					t.Fatal("revoked")
				}
			} else if m.gapReliable.Load() != 0 || len(c.frames) != 1 || !bytes.Equal(c.frames[0], f) {
				t.Fatal("unexpected fallback", len(c.frames))
			}
		})
	}
}
