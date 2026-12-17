package vpn

import (
	"encoding/binary"
	"testing"
	"time"
)

// The first repair train is still draining when a separate short request
// disappears. The second gap must not inherit the first train's deadline.
func TestMeshDisjointGapDeadline(t *testing.T) {
	now := time.Unix(100, 0)
	l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
	l.meshQUIC.rtt.Store(20000)
	var w meshSmallWindow
	w.head = len(w.checks) - 1
	w.accept(1)
	w.accept(26)
	w.feedbackAt(l, now)
	w.accept(12)
	w.accept(28)
	w.accept(29)
	w.feedbackAt(l, now.Add(10*time.Millisecond))
	if len(l.probes) != 2 {
		t.Fatal("expected two independent initial requests")
	}
	<-l.probes
	<-l.probes
	w.feedbackAt(l, now.Add(46*time.Millisecond))
	due := w.nextGapCheck()
	t.Logf("second check ms=%d", due.Sub(now).Milliseconds())
	if due != now.Add(50*time.Millisecond) || len(l.probes) != 0 {
		t.Fatal("short gap stuck behind drain")
	}
	w.feedbackAt(l, due)
	if len(l.probes) != 1 {
		t.Fatal("missing short retry")
	}
	b := <-l.probes
	if binary.BigEndian.Uint64(b[1:]) != 27 || binary.BigEndian.Uint64(b[9:]) != 27 {
		t.Fatal("unexpected retry range")
	}
	if w.nextGapCheck() != now.Add(82*time.Millisecond) {
		t.Fatal("old deadline changed")
	}
	w.feedbackAt(l, now.Add(82*time.Millisecond))
	if len(l.probes) != 1 {
		t.Fatal("lost original gap")
	}
	b = <-l.probes
	if binary.BigEndian.Uint64(b[1:]) != 2 || binary.BigEndian.Uint64(b[9:]) != 9 {
		t.Fatal("burst pacing changed")
	}
}

// Exercise both gap queues across wrap, including equal deadlines. A full
// circular queue must keep every other range when its head is deferred.
func TestMeshCheckOrder(t *testing.T) {
	now := time.Unix(100, 0)
	var w meshSmallWindow
	for _, q := range [][]meshGapCheck{w.checks[:], w.final[:]} {
		for head := range q {
			for i := range q {
				insertMeshCheck(q, head, i, meshGapCheck{original: uint64(i + 1), due: now.Add(time.Duration(i%3) * time.Millisecond)})
			}
			n := 0
			for group := 0; group < 3; group++ {
				for i := group; i < len(q); i += 3 {
					if q[(head+n)%len(q)].original != uint64(i+1) {
						t.Fatal(head, n, q)
					}
					n++
				}
			}
		}
	}
	w.head = len(w.checks) - 1
	w.count = len(w.checks)
	w.checks[w.head].due = now.Add(time.Second)
	w.deferHead()
	if w.head != 0 || w.checks[len(w.checks)-1].original != 1 {
		t.Fatal("full ring lost the deferred check")
	}
	for i := 1; i < w.count; i++ {
		if w.checks[i].due.Before(w.checks[i-1].due) {
			t.Fatal("deadline order")
		}
	}
}
