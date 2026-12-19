package vpn

import (
	"bytes"
	"testing"
	"time"
)

func TestMeshGapConfirm(t *testing.T) {
	for _, mode := range []string{"legacy", "lost", "short", "malformed", "unnegotiated"} {
		t.Run(mode, func(t *testing.T) {
			stream := &meshRepairTestStream{short: mode == "short"}
			m := new(meshQUICMetrics)
			h := newMeshHistory(m)
			h.confirm = mode != "legacy"
			h.reliable = stream
			l := &overlayLink{history: h, meshQUIC: m, probes: make(chan []byte, 4)}
			var w meshSmallWindow
			now := time.Unix(400, 0)
			w.trackGap(l, now, 5, 6)
			original := <-l.probes
			if original[0] != meshGapType || h.sendConfirm(original) {
				t.Fatal("first request must use DATAGRAM")
			}
			w.feedbackAt(l, now.Add(100*time.Millisecond))
			select {
			case b := <-l.probes:
				sent := h.sendConfirm(b)
				if !bytes.Equal(original, b) {
					t.Fatal("wire mismatch")
				}
				if !sent {
					if mode != "legacy" && mode != "short" {
						t.Fatal("no stream record")
					}
					if stream.closed != (mode == "short") {
						t.Fatal("unexpected stream closure")
					}
					return
				}
			default:
				t.Fatal("missing recheck")
			}
			if (m.gapFirstStream.Load() == 1) != (mode == "saturated") || (m.gapFirstFallback.Load() == 1) != (mode == "failed") {
				t.Fatal("first feedback counter mismatch")
			}
			rx := newMeshHistory(m)
			if mode == "malformed" {
				stream.buf.Bytes()[18] = 100
			}
			readMeshRecords(&stream.buf, func(g [][]byte) {
				if len(g) != 1 || g[0][0] != meshGapType {
					t.Fatal("unexpected batch")
				}
				rx.request(g[0])
			}, nil, mode != "unnegotiated")
			if mode == "lost" {
				if len(rx.requests) != 1 || <-rx.requests != (meshGap{5, 6}) {
					t.Fatal("bad gap")
				}
			} else if len(rx.requests) != 0 {
				t.Fatal("invalid feedback")
			}
		})
	}
}

func TestMeshGapFirstFeedback(t *testing.T) {
	for _, mode := range []string{"saturated", "normal", "short", "fast", "legacy", "failed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.rtt.Store(150000)
			m.cwnd.Store(12000)
			m.inflight.Store(11200)
			h := newMeshHistory(m)
			h.confirm = mode != "legacy"
			stream := &meshRepairTestStream{short: mode == "failed"}
			h.reliable = stream
			l := &overlayLink{history: h, meshQUIC: m, probes: make(chan []byte, 2)}
			last := uint64(15)
			switch mode {
			case "normal":
				m.inflight.Store(2000)
			case "short":
				last--
			case "fast":
				m.rtt.Store(149999)
			case "unknown":
				m.cwnd.Store(0)
			}
			w := new(meshSmallWindow)
			w.requestGap(l, 8, last)
			b := <-l.probes
			if h.sendConfirm(b) != (mode == "saturated") || b[0] != meshGapType || len(l.probes) != 0 || stream.closed != (mode == "failed") {
				t.Fatal("unexpected feedback transport")
			}
			rx := newMeshHistory(m)
			if mode == "saturated" {
				readMeshRecords(&stream.buf, func(g [][]byte) { rx.request(g[0]) }, nil, true)
			} else {
				rx.request(b)
			}
			if len(rx.requests) != 1 || <-rx.requests != (meshGap{8, last}) {
				t.Fatal("range changed")
			}
		})
	}
}
