package vpn

import (
	"encoding/binary"
	"encoding/csv"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestMeshPublicResumeReplay(t *testing.T) {
	replayMeshPublicLoss(t, "testdata/mesh_c_resume_loss.csv", 167)
}

func TestMeshResumeSingleton(t *testing.T) {
	now := time.Unix(600, 0)
	var s meshSmallSender
	var w meshSmallWindow
	m := new(meshQUICMetrics)
	m.cwnd.Store(64000)
	h := newMeshHistory(m)
	c := new(smallCapture)
	l := &overlayLink{meshQUIC: m, history: h, conn: c, probes: make(chan []byte, 8)}
	p := smallPacket("10.77.3.1", "10.77.2.1")
	for i, dt := range []int{0, 10, 20, 48, 55, 62} {
		at := now.Add(time.Duration(dt) * time.Millisecond)
		s.observe(at)
		if i == 3 && (s.streak != 1 || !s.protectSingleton()) {
			t.Fatal("unprotected restart")
		}
		if _, err := s.send(l, [][]byte{p}, at); err != nil {
			t.Fatal(err)
		}
		if i != 3 {
			w.accept(s.seq)
			w.feedbackAt(l, at)
		}
	}
	if len(l.probes) != 1 {
		t.Fatal("no gap feedback")
	}
	b := <-l.probes
	if binary.BigEndian.Uint64(b[1:]) != 4 || binary.BigEndian.Uint64(b[9:]) != 4 {
		t.Fatal("wrong gap")
	}
	enqueueMeshTestGap(h, 4, 4)
	h.retry(l, now.Add(100*time.Millisecond))
	if len(c.frames) != 7 || !w.accept(binary.BigEndian.Uint64(c.frames[6][2:])) || w.accept(4) {
		t.Fatal("repair or deduplication")
	}
	s.observe(now.Add(90 * time.Millisecond))
	if !s.protectSingleton() {
		t.Fatal("tail not protected")
	}
	s.observe(now.Add(120 * time.Millisecond))
	if s.protectSingleton() {
		t.Fatal("sparse traffic extended tail")
	}
	s.priority = true
	if !s.protectSingleton() {
		t.Fatal("route change")
	}
}

func TestMeshResumeShortCredit(t *testing.T) {
	for _, mode := range []string{"fit", "tight", "stale", "queue", "pto", "revoked", "isolated", "legacy", "retry"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(750, 0)
			m := new(meshQUICMetrics)
			m.lastLoss.Store(now.Add(-10 * time.Millisecond).UnixNano())
			m.previousLoss.Store(now.Add(-21 * time.Millisecond).UnixNano())
			m.cwnd.Store(2400)
			m.inflight.Store(1920)
			h := newMeshHistory(m)
			c := new(smallCapture)
			stream := new(meshRepairTestStream)
			l := &overlayLink{meshQUIC: m, history: h, conn: c, queue: make(chan *overlayPacket, 1)}
			h.witness = true
			h.reliable = stream
			var s meshSmallSender
			for i := 0; i < 2; i++ {
				if _, err := s.send(l, [][]byte{smallPacket("10.77.3.1", "10.77.2.1")}, now.Add(-90*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			h.pending = meshGap{1, 2}
			h.expires = now.Add(time.Second)
			switch mode {
			case "tight":
				m.inflight.Store(2390)
			case "stale":
				h.cache[1].when = now.Add(-meshDrainTTL)
			case "queue":
				l.queue <- new(overlayPacket)
			case "pto":
				m.consecutivePTO.Store(1)
			case "revoked":
				l.allow = func([]byte) bool { return false }
			case "isolated":
				m.previousLoss.Store(0)
			case "legacy":
				h.witness = false
			case "retry":
				h.cache[1].lastRetry = now.Add(-time.Millisecond)
			}
			h.retry(l, now)
			if len(c.frames) != 2 || (stream.buf.Len() > 0) != (mode == "fit") {
				t.Fatal("unexpected repair", len(c.frames), stream.buf.Len())
			}
			if mode == "fit" && (h.pending.first != 2 || m.gapRetries.Load() != 1 || !h.cache[2].lastRetry.IsZero()) {
				t.Fatal("exceeded credit")
			}
		})
	}
}

// Only timing, direction and wire length come from capture. Model each
// payload-sized loss independently, with feedback at 80 ms and fixed
// residual credit. Neither QUIC frame sizes nor ACK timing are observable
// from the encrypted prefix. Full credit returns at the chosen deadline.
func TestMeshResumeCreditTrace(t *testing.T) {
	f, err := os.Open("testdata/mesh_c_flap_loss.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 232 {
		t.Fatal(err, len(rows))
	}
	for _, wait := range []time.Duration{200 * time.Millisecond, 1100 * time.Millisecond} {
		for _, room := range []uint64{480, 1100, 2400} {
			prev := map[string]int64{}
			total, early, expired := 0, 0, 0
			for _, row := range rows[1:] {
				us, err := strconv.ParseInt(row[0], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				wire, err := strconv.Atoi(row[2])
				if err != nil {
					t.Fatal(err)
				}
				at := time.UnixMicro(us)
				prior := prev[row[1]]
				prev[row[1]] = at.UnixNano()
				count := (wire - 40) / 92
				if count < 1 {
					continue
				}
				total++
				m := new(meshQUICMetrics)
				m.cwnd.Store(2400)
				m.inflight.Store(2400 - room)
				m.lastLoss.Store(at.UnixNano())
				m.previousLoss.Store(prior)
				h := newMeshHistory(m)
				l := &overlayLink{meshQUIC: m, history: h, conn: new(smallCapture)}
				h.witness = true
				h.reliable = new(meshRepairTestStream)
				data := make([]byte, meshSmallHeader)
				data[0] = meshSmallType
				binary.BigEndian.PutUint64(data[2:], 1)
				for i := 0; i < count; i++ {
					data = append(data, smallPacket("10.77.3.1", "10.77.2.1")...)
				}
				h.remember(1, data, meshSmallHeader, at)
				h.pending = meshGap{1, 1}
				h.expires = at.Add(1080 * time.Millisecond)
				h.retry(l, at.Add(80*time.Millisecond))
				early += int(m.gapRetries.Load())
				m.inflight.Store(0)
				h.retry(l, at.Add(wait))
				expired += int(m.gapExpired.Load())
				if h.busy() || m.gapExpired.Load()+m.gapRetries.Load() != 1 {
					t.Fatal("missing outcome")
				}
			}
			t.Logf("full=%v room=%d records=%d early=%d expired=%d", wait, room, total, early, expired)
			if room == 2400 && early != total || wait < time.Second && expired != 0 {
				t.Fatal("unexpected regression")
			}
		}
	}
}
