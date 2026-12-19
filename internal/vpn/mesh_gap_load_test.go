package vpn

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

// A path can retire after the reverse path releases a burst of NACKs.
// No more ordinary data will arrive to trigger a second request.
func TestMeshRetireScattered(t *testing.T) {
	for _, mode := range []string{"four-slots", "retiring", "isolated", "revoked", "resumed", "expired"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.cwnd.Store(65536)
			h := newMeshHistory(m)
			if mode == "four-slots" {
				h.requests = make(chan meshGap, 4)
			}
			stream := new(meshRepairTestStream)
			h.reliable = stream
			c := new(smallCapture)
			l := &overlayLink{conn: c, history: h, meshQUIC: m, wideBatch: true}
			now := time.Unix(200, 0)
			var s meshSmallSender
			p := smallPacket("10.77.3.1", "10.77.4.1")
			for i := 1; i <= 32; i++ {
				p[28] = byte(i)
				if _, err := s.send(l, [][]byte{p}, now.Add(time.Duration(i-32)*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			h.witness = true
			h.markTail(l, s.seq, now)
			m.lastLoss.Store(now.UnixNano())
			if mode != "isolated" {
				m.previousLoss.Store(now.Add(-time.Millisecond).UnixNano())
			}
			if mode == "revoked" {
				l.allow = func([]byte) bool { return false }
			}
			if mode == "resumed" {
				s.send(l, [][]byte{p}, now)
			}
			if mode == "expired" {
				now = now.Add(meshDrainTTL)
			}
			for i := 1; i < 32; i += 2 {
				var b [17]byte
				b[0] = meshGapType
				binary.BigEndian.PutUint64(b[1:], uint64(i))
				binary.BigEndian.PutUint64(b[9:], uint64(i))
				h.request(b[:])
			}
			for i := 0; i < 16; i++ {
				h.retry(l, now.Add(time.Duration(i+1)*6*time.Millisecond))
			}
			seen := 0
			readMeshRepairRecords(&stream.buf, func(frames [][]byte) {
				for _, f := range frames {
					if len(f) <= meshSmallHeader+28 || int(f[meshSmallHeader+28]) != 2*seen+1 {
						t.Fatal("unexpected frame")
					}
					seen++
				}
			}, func(seq uint64) {
				if seq != 32 {
					t.Fatal(seq)
				}
			})
			snap := m.snapshot()
			want, lost := 16, 0
			if mode == "four-slots" {
				want, lost = 4, 12
			}
			if mode == "revoked" {
				want = 0
			}
			wantStream := 0
			if mode == "four-slots" || mode == "retiring" {
				wantStream = want
			}
			if snap.GapReceived != 16 || int(snap.GapFull) != lost || int(snap.GapRetries) != want || seen != wantStream || int(snap.GapBurstStream) != wantStream {
				t.Fatal(snap, seen)
			}
			t.Logf("requests=16 full=%d sent=%d stream=%d", lost, want, seen)
		})
	}
}

func TestMeshRelayBurstWake(t *testing.T) {
	for _, urgent := range []bool{false, true} {
		l := &overlayLink{ctx: context.Background(), queue: make(chan *overlayPacket, 16), schedule: &meshSmallSchedule{wake: make(chan struct{}, 1)}, stats: new(Stats)}
		b := meshRelayBurst{at: time.Now()}
		count := 11
		if urgent {
			count = 3
		}
		for i := 0; i < count; i++ {
			p := smallPacket("10.77.1.1", "10.77.3.1")
			if i == 1 && urgent {
				p[1] = 46 << 2
			}
			if !l.enqueuePacket(p, true, nil, 0, "a", true, nil, &b) {
				t.Fatal("enqueue")
			}
		}
		if !b.queued || b.urgent != urgent || len(l.schedule.wake) != 0 {
			t.Fatal("incorrect wake before commit")
		}
		l.notifyQueue(b.urgent, true, true)
		if len(l.schedule.wake) != 1 {
			t.Fatal("missing wake")
		}
		for i := 0; i < count; i++ {
			p := <-l.queue
			if p.queuedAt != b.at || p.urgent != (urgent && i == 1) {
				t.Fatal("lost marker")
			}
			overlayPackets.Put(p)
		}
	}
}

func TestMeshFeedbackCapacity(t *testing.T) {
	m := new(meshQUICMetrics)
	l := &overlayLink{meshQUIC: m, probes: make(chan []byte, 8)}
	l.enableMeshFeedback()
	var w meshSmallWindow
	for i := uint64(1); i <= uint64(len(w.checks)); i++ {
		w.requestGap(l, 2*i, 2*i)
	}
	for i := 0; i < 8; i++ {
		select {
		case l.probes <- nil:
		default:
			t.Fatal("probe capacity lost")
		}
	}
	w.requestGap(l, 1, 1)
	for i := 0; i < len(w.checks); i++ {
		l.history.request(<-l.probes)
	}
	l.history.request([]byte{meshGapType})
	var b [17]byte
	b[0] = meshGapType
	binary.BigEndian.PutUint64(b[1:], 37)
	binary.BigEndian.PutUint64(b[9:], 37)
	l.history.request(b[:])
	snap := m.snapshot()
	if snap.GapReceived != 17 || snap.GapFull != 1 || snap.GapLocalFull != 1 || snap.GapRequests != 16 {
		t.Fatal(snap)
	}
	for i := uint64(1); i <= 16; i++ {
		if g := <-l.history.requests; g != (meshGap{2 * i, 2 * i}) {
			t.Fatal("gap reordered", g)
		}
	}
}
