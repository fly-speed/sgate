package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// Reproduce a repeat NACK for 832 blocking first delivery of 835 while
// the live QUIC stream is making progress with less than one free MTU.
func TestMeshStreamBlockedRepeat(t *testing.T) {
	for _, mode := range []string{"queued", "range", "spent", "overwritten", "deferred", "revoked", "datagram", "cooldown", "broken", "reused", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.cwnd.Store(2400)
			m.inflight.Store(1900)
			m.acked.Store(20)
			m.rtt.Store(80000)
			h := newMeshHistory(m)
			h.witness = true
			r := new(meshRepairTestStream)
			h.reliable = r
			l := &overlayLink{conn: new(smallCapture), meshQUIC: m, history: h}
			now := time.Unix(2000, 0)
			for seq := uint64(832); seq <= 835; seq++ {
				b := make([]byte, meshSmallHeader)
				b[0] = meshSmallType
				binary.BigEndian.PutUint64(b[2:], seq)
				for i := 0; i < 8; i++ {
					b = append(b, smallPacket("10.77.3.1", "10.77.4.1")...)
				}
				h.remember(seq, b, meshSmallHeader, now.Add(-200*time.Millisecond))
				if seq < 835 {
					f := &h.cache[seq%meshHistorySize]
					f.streamed = true
					f.retried(now.Add(-90 * time.Millisecond))
				}
			}
			h.pending = meshGap{832, 832}
			h.expires = now.Add(940 * time.Millisecond)
			m.lastLoss.Store(now.Add(-30 * time.Millisecond).UnixNano())
			m.previousLoss.Store(now.Add(-40 * time.Millisecond).UnixNano())
			f := &h.cache[832%meshHistorySize]
			switch mode {
			case "datagram", "cooldown":
				f.streamed = false
				f.lastRetry = now.Add(-110 * time.Millisecond)
				if mode == "cooldown" {
					f.lastRetry = now
				}
			case "spent":
				f.retried(now)
			case "broken":
				h.reliable = nil
			case "legacy":
				h.witness = false
			case "overwritten":
				// An actual overwrite replaces both the slot and its wire
				// sequence, and clears all retry evidence.
				newSeq := uint64(832 + meshHistorySize)
				frame := append([]byte(nil), f.data...)
				binary.BigEndian.PutUint64(frame[2:], newSeq)
				h.remember(newSeq, frame, meshSmallHeader, now)
			case "reused":
				f.seq += meshHistorySize
			case "revoked":
				l.allow = func([]byte) bool { return false }
			}
			if mode == "range" {
				h.pending.last = 835
			} else if mode == "deferred" {
				h.deferredGap = meshGap{835, 835}
			} else {
				enqueueMeshTestGap(h, 835, 835)
			}
			h.retry(l, now)
			switch mode {
			case "queued", "deferred", "spent", "overwritten":
				if h.pending.first != 835 || len(h.requests) != 0 || h.deferredGap.first != 0 {
					t.Fatal("head not advanced", h.pending)
				}
			}
			h.retry(l, now.Add(55*time.Millisecond))
			if mode == "cooldown" && (h.pending.first != 832 || r.buf.Len() != 0) {
				t.Fatal("premature final copy")
			}
			h.retry(l, now.Add(100*time.Millisecond))
			switch mode {
			case "datagram", "cooldown":
				if r.buf.Len() != 748 || binary.BigEndian.Uint64(r.buf.Bytes()[4:]) != 832 || f.seq != 0 || m.gapRetries.Load() != 1 || m.streamCovered.Load() != 0 {
					t.Fatal("final DATAGRAM retry lost", r.buf.Len(), h.pending)
				}
			case "queued", "range", "spent", "overwritten", "deferred":
				want := uint64(1)
				if mode == "range" {
					want = 3
				}
				if mode == "spent" || mode == "overwritten" {
					want = 0
					if m.gapMiss.Load() != 1 {
						t.Fatal("spent request not accounted")
					}
				}
				if m.snapshot().StreamCovered != want {
					t.Fatal(m.snapshot().StreamCovered)
				}
				if r.buf.Len() != 748 || binary.BigEndian.Uint64(r.buf.Bytes()[4:]) != 835 || m.gapRetries.Load() != 1 || h.busy() {
					t.Fatal("head blocked or duplicate", r.buf.Len(), h.pending)
				}
			case "revoked":
				if r.buf.Len() != 0 || m.deniedFeedback.Load() != 1 {
					t.Fatal("policy bypass")
				}
			default:
				if h.pending.first != 832 || r.buf.Len() != 0 {
					t.Fatal("unsafe skip")
				}
			}
		})
	}
}

func TestMeshStreamAdvanceBound(t *testing.T) {
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	now := time.Unix(3000, 0)
	for i := uint64(1); i <= 65; i++ {
		f := &h.cache[i]
		f.seq = i
		f.lastRetry = now
		f.streamed = true
	}
	h.pending = meshGap{1, 64}
	h.deferredGap = meshGap{65, 65}
	h.requests <- meshGap{66, 66}
	if h.advanceCovered(m, now) || h.pending.first != 65 || m.streamCovered.Load() != 64 || len(h.requests) != 1 {
		t.Fatal("work cap", h.pending)
	}
	if !h.advanceCovered(m, now) || h.pending.first != 66 || m.streamCovered.Load() != 65 || len(h.requests) != 0 {
		t.Fatal("FIFO order", h.pending)
	}
	f := &h.cache[66]
	f.lastRetry = now
	f.data = make([]byte, meshSmallHeader)
	binary.BigEndian.PutUint64(f.data[2:], 66+meshHistorySize)
	if !h.advanceCovered(m, now) || h.pending.first != 66 || m.gapMiss.Load() != 0 {
		t.Fatal("recycled slot", h.pending)
	}
}

func TestMeshBlockedExpiredHead(t *testing.T) {
	now := time.Unix(5000, 0)
	m := new(meshQUICMetrics)
	h := newMeshHistory(m)
	h.pending = meshGap{1, 2}
	h.deferredGap = meshGap{3, 4}
	h.cache[1] = meshHistoryFrame{seq: 1, when: now.Add(-2501 * time.Millisecond)}
	h.cache[2] = meshHistoryFrame{seq: 2, when: now.Add(-1001 * time.Millisecond), lastRetry: now.Add(-time.Second)}
	h.cache[3] = meshHistoryFrame{seq: 3, when: now.Add(-2500 * time.Millisecond)}
	h.cache[4] = meshHistoryFrame{seq: 4, when: now.Add(-time.Second), lastRetry: now.Add(-time.Second)}
	if !h.advanceCovered(m, now) || h.pending.first != 3 || m.gapExpired.Load() != 2 || m.gapUncovered.Load() != 2 {
		t.Fatal("failed to skip exhausted entries or lost blackout eligibility")
	}
	h.pending.first++
	if !h.advanceCovered(m, now) || h.pending.first != 4 {
		t.Fatal("lost final retry at boundary")
	}
}
