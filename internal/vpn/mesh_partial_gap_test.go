package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// A burst on the retiring path has already lost two repair frames.
// Simulate the recheck timer after the old sender has gone quiet.
func TestMeshPartialGapProgress(t *testing.T) {
	for _, witness := range []bool{true, false} {
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
		now := time.Unix(1, 0)
		var w meshSmallWindow
		w.count = 1
		w.checks[0] = meshGapCheck{meshGap: meshGap{249, 296}, original: 249, due: now}
		for n := uint64(249); n <= 296; n++ {
			if n == 281 || n == 282 || n > 282 && !witness {
				continue
			}
			w.seen[n%256] = n
		}
		for i := 0; i <= 4; i++ {
			w.feedbackAt(l, now.Add(time.Duration(i)*48*time.Millisecond))
			if len(l.probes) == 0 {
				continue
			}
			f := <-l.probes
			a, b := binary.BigEndian.Uint64(f[1:]), binary.BigEndian.Uint64(f[9:])
			t.Logf("witness=%v recheck_ms=%d range=%d-%d", witness, i*48, a, b)
			if a != 281 || witness && (i != 0 || b != 282) || !witness && (i != 1 || b != 288) {
				t.Fatal("bad repair range or timing")
			}
			break
		}
		if l.meshQUIC.gapRequests.Load() != 1 {
			t.Fatal("expected exactly one request")
		}
	}
}

func TestMeshShortReplyBudget(t *testing.T) {
	var s meshSmallSchedule
	now := time.Unix(100, 0)
	p := smallPacket("10.77.1.1", "10.77.2.1")
	s.received(p, now)
	p[14], p[18] = p[18], p[14]
	p[21], p[23] = p[23], p[21]
	if !s.urgent(p, now.Add(2500*time.Microsecond)) || s.urgent(p, now.Add(2600*time.Microsecond)) {
		t.Fatal("reply deadline or rate limit")
	}
	var fresh meshSmallSchedule
	fresh.received(p, now)
	p[14], p[18] = p[18], p[14]
	p[21], p[23] = p[23], p[21]
	if fresh.urgent(p, now.Add(3100*time.Microsecond)) {
		t.Fatal("expired reply")
	}
}

// A moving repair frontier must not trigger a second request for
// packets still being drained, or forget a hole in the final pass.
func TestMeshRepairFrontier(t *testing.T) {
	for prefix := 8; prefix < 64; prefix++ {
		l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 4)}
		var w meshSmallWindow
		now := time.Unix(1, 0)
		w.count = 1
		w.checks[0] = meshGapCheck{meshGap: meshGap{241, 304}, original: 241, due: now}
		first := uint64(241 + prefix)
		for n := uint64(241); n < first; n++ {
			w.accept(n)
		}
		w.high, w.checked = 306, 305
		w.feedbackAt(l, now)
		if len(l.probes) != 0 || w.nextGapCheck() != now.Add(48*time.Millisecond) {
			t.Fatalf("prefix %d: grace lost", prefix)
		}
		w.feedbackAt(l, now.Add(48*time.Millisecond))
		if len(l.probes) != 1 {
			t.Fatalf("prefix %d: no retry", prefix)
		}
		f := <-l.probes
		if binary.BigEndian.Uint64(f[1:]) != first || binary.BigEndian.Uint64(f[9:]) != min(first+7, 304) {
			t.Fatalf("prefix %d: %x", prefix, f)
		}
	}
}
