package vpn

import (
	"encoding/binary"
	"encoding/csv"
	"os"
	"strconv"
	"testing"
	"time"
)

// Sender-side replay only. Capture ordinals identify synthetic records,
// not decrypted QUIC frames. Include every missing UDP datagram, even
// possible ACKs. Model feedback arriving together every 40 ms.
func TestMeshPublicLossReplay(t *testing.T) {
	replayMeshPublicLoss(t, "testdata/mesh_c_loss.csv", 82)
}

func TestMeshPublicSwitchLossReplay(t *testing.T) {
	// C outbound, 12:37 run. The 130–140 s window preceded a route switch.
	replayMeshPublicLoss(t, "testdata/mesh_c_switch_loss.csv", 164)
}

func replayMeshPublicLoss(t *testing.T, path string, expected int) {
	t.Helper()
	replayMeshSizedLoss(t, path, expected, false)
}

// Model path-sized frames only for the 20:06 trace. UDP size is a
// proxy, not evidence of the contents of the encrypted QUIC payload.
func TestMeshPublicWideLossReplay(t *testing.T) {
	replayMeshSizedLoss(t, "testdata/mesh_c_2006_loss.csv", 197, true)
}
// Both C egresses were impaired before the B-C route recovered.
// Only sender-side missing datagram ordinals are modeled here.
func TestMeshPublicReturnLossReplay(t *testing.T) {
	replayMeshSizedLoss(t, "testdata/mesh_c_return_loss.csv", 158, true)
}

func replayMeshSizedLoss(t *testing.T, path string, expected int, wide bool) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	total, turns, datagrams, streams := 0, 0, 0, 0
	for _, peer := range []string{"B", "D"} {
		m := new(meshQUICMetrics)
		m.cwnd.Store(64000)
		h := newMeshHistory(m)
		r := new(meshRepairTestStream)
		h.reliable = r
		h.witness = true
		c := new(smallCapture)
		l := &overlayLink{conn: c, meshQUIC: m, history: h, wideBatch: true}
		if wide {
			l.pathBatch = true
			m.mtu.Store(1400)
		}
		missing := map[uint64]bool{}
		accept := func(frame []byte) {
			seq := binary.BigEndian.Uint64(frame[2:])
			if !missing[seq] {
				t.Fatal("unrequested or repeated", peer, seq)
			}
			delete(missing, seq)
		}
		var due, ready time.Time
		drain := func() {
			if ready.Before(due) {
				ready = due
			}
			for h.busy() {
				if len(missing) == 0 {
					t.Fatal("unexpected pending request")
				}
				before := len(missing)
				h.retry(l, ready)
				turns++
				for _, frame := range c.frames {
					accept(frame)
					datagrams++
				}
				c.frames = c.frames[:0]
				if r.buf.Len() > 0 {
					streams++
					readMeshRepairs(&r.buf, func(group [][]byte) {
						for _, frame := range group {
							accept(frame)
						}
					})
				}
				if before == len(missing) {
					t.Fatal("no progress", peer, due)
				}
				ready = ready.Add(6 * time.Millisecond)
			}
			if len(missing) != 0 {
				t.Fatal("missing", peer, missing)
			}
		}
		for _, row := range rows[1:] {
			if row[1] != peer {
				continue
			}
			us, err := strconv.ParseInt(row[0], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			seq, err := strconv.ParseUint(row[3], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			at := time.UnixMicro(us)
			if !at.Add(40 * time.Millisecond).Before(due) {
				drain()
				due = time.UnixMicro((us/40000 + 1) * 40000).Add(40 * time.Millisecond)
			}
			m.previousLoss.Store(m.lastLoss.Swap(at.UnixNano()))
			m.acked.Add(4)
			frame := make([]byte, meshSmallHeader)
			frame[0] = meshSmallType
			binary.BigEndian.PutUint64(frame[2:], seq)
			count := 12
			if wide {
				size, err := strconv.Atoi(row[2])
				if err != nil {
					t.Fatal(err)
				}
				if size >= 1320 {
					count = 14
				}
			}
			for i := 0; i < count; i++ {
				frame = append(frame, smallPacket("10.77.3.1", "10.77.1.1")...)
			}
			h.remember(seq, frame, meshSmallHeader, at)
			enqueueMeshTestGap(h, seq, seq)
			missing[seq] = true
			total++
		}
		drain()
	}
	if total != expected {
		t.Fatal(total)
	}
	t.Logf("requests=%d turns=%d datagrams=%d stream_writes=%d", total, turns, datagrams, streams)
}

// B to C at 330–340 s of the 15:50 trial. B identifies the captured
// sending link here. The peer label only partitions the replay queues.
func TestMeshPublicDetourLossReplay(t *testing.T) {
	replayMeshPublicLoss(t, "testdata/mesh_b_detour_loss.csv", 54)
}

// Relative times and sender-side UDP ordinals only. The 19:22 trace
// contains 31 unmatched C→B packets and 68 unmatched C→D packets.
func TestMeshPublicOutboundBurstReplay(t *testing.T) {
	replayMeshPublicLoss(t, "testdata/mesh_c_1922_loss.csv", 99)
}

// B to C during the 180–190 s route change. Includes a run of 23
// consecutive unmatched public packets. B labels the capture source.
func TestMeshPublicRouteChangeReplay(t *testing.T) {
	replayMeshPublicLoss(t, "testdata/mesh_b_1945_loss.csv", 44)
}

// D to C before the 21:18 route change. Exercise normal credit across
// the full trace. TestMeshPressurePair covers the low-credit case.
func TestMeshPublicArrivalLossReplay(t *testing.T) {
	replayMeshSizedLoss(t, "testdata/mesh_d_2118_loss.csv", 41, true)
}
