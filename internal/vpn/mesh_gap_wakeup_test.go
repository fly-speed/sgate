//go:build go1.25

package vpn

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestMeshConfirmationWake(t *testing.T) {
	for _, kind := range []string{"adjacent", "healed", "single", "retry-first"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := net.Pipe()
				defer b.Close()
				c := newRecordConnection(a)
				defer c.CloseWithError(0, "done")
				l := &overlayLink{conn: c, meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 8)}
				l.meshQUIC.rtt.Store(48000)
				var w meshSmallWindow
				var timer meshGapTimer
				var mu sync.Mutex
				defer timer.stop(&mu)
				mu.Lock()
				for _, seq := range []uint64{1, 3, 5} {
					if kind == "single" && seq == 3 {
						w.accept(2)
					}
					w.accept(seq)
					w.feedbackAt(l, time.Now())
				}
				if kind != "single" {
					select {
					case p := <-l.probes:
						if binary.BigEndian.Uint64(p[1:]) != 2 {
							t.Error("wrong first hole")
						}
					default:
						t.Error("missing first hole")
					}
				}
				if kind == "retry-first" {
					w.checks[w.head].due = time.Now().Add(4 * time.Millisecond)
				}
				timer.start(&mu, &w, l)
				mu.Unlock()
				if kind == "healed" {
					mu.Lock()
					w.accept(4)
					timer.start(&mu, &w, l)
					mu.Unlock()
				}
				time.Sleep(6*time.Millisecond - time.Nanosecond)
				synctest.Wait()
				if len(l.probes) != 0 {
					t.Fatal("early feedback")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if kind == "single" || kind == "healed" {
					time.Sleep(23 * time.Millisecond)
					synctest.Wait()
					if len(l.probes) != 0 {
						t.Fatal("unnecessary feedback")
					}
					if kind == "healed" {
						return
					}
					time.Sleep(time.Millisecond)
					synctest.Wait()
				}
				for len(l.probes) > 0 {
					p := <-l.probes
					if binary.BigEndian.Uint64(p[1:]) == 4 && binary.BigEndian.Uint64(p[9:]) == 4 {
						return
					}
				}
				t.Error("no confirmation at deadline")
			})
		})
	}
}

func TestMeshRepairedBurstBehindSingleton(t *testing.T) {
	for _, mode := range []string{"repaired", "partial", "full", "far", "expired"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &overlayLink{meshQUIC: new(meshQUICMetrics), probes: make(chan []byte, 2)}
				var w meshSmallWindow
				w.head = len(w.checks) - 1
				now := time.Now()
				w.trackGap(l, now, 2, 2)
				w.trackGap(l, now, 11, 13)
				if mode != "full" {
					<-l.probes
					<-l.probes
				}
				if mode == "expired" {
					w.checks[w.head].due = now
				}
				old := w.checks[w.head]
				for i := uint64(11); i <= 14; i++ {
					if mode != "partial" || i != 12 {
						w.accept(i)
					}
				}
				if mode == "far" {
					w.accept(22)
				} else {
					w.accept(16)
				}
				w.checked = w.high - 2
				var mu sync.Mutex
				var timer meshGapTimer
				defer timer.stop(&mu)
				timer.start(&mu, &w, l)
				timer.start(&mu, &w, l)
				if w.count != 2 || w.checks[w.head] != old {
					t.Fatal("changed outstanding retry")
				}
				if mode == "repaired" {
					if len(l.probes) != 1 {
						t.Fatal("expected exactly one immediate request")
					}
					p := <-l.probes
					if binary.BigEndian.Uint64(p[1:]) != 15 || binary.BigEndian.Uint64(p[9:]) != 15 {
						t.Fatal("incorrect gap")
					}
				} else if w.checked != w.high-2 || w.checks[0].last != 13 {
					t.Fatal("unexpected acceleration")
				}
			})
		})
	}
}
