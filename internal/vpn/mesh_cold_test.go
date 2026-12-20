package vpn

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

func TestMeshColdPairOrder(t *testing.T) {
	a, b := "tcp://127.0.0.1:8447", "quic://127.0.0.1:8447"
	if !coldPair([]string{a, b}) || coldPair([]string{b, a}) || coldPair([]string{a}) || coldPair([]string{a, "quic://127.0.0.2:8447"}) {
		t.Fatal("changed endpoint order or target")
	}
}

func TestMeshColdRace(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stalls int
		want   int
		calls  int
	}{{"fast", 0, 0, 1}, {"slow", 1, 0, 2}, {"third", 2, 0, 3}, {"fourth", 3, 0, 4}, {"blocked", 4, 1, 5}, {"refused", -1, 1, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var calls, claims atomic.Int32
			ok, winner := raceMeshHello(ctx, 40*time.Millisecond, func(c context.Context, index int, claim func() bool) bool {
				count := int(calls.Add(1))
				if tc.stalls < 0 && index == 0 {
					return false
				}
				if count <= tc.stalls {
					<-c.Done()
					return false
				}
				if !claim() {
					return false
				}
				claims.Add(1)
				return c.Err() == nil
			})
			if !ok || winner != tc.want || int(calls.Load()) != tc.calls || claims.Load() != 1 || ctx.Err() != nil {
				t.Fatalf("ok=%v winner=%d calls=%d claims=%d", ok, winner, calls.Load(), claims.Load())
			}
		})
	}
}
func TestMeshColdSimultaneousHello(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ready := make(chan struct{})
	var calls, wins atomic.Int32
	ok, _ := raceMeshHello(ctx, time.Millisecond, func(c context.Context, index int, claim func() bool) bool {
		if calls.Add(1) == 5 {
			close(ready)
		}
		select {
		case <-ctx.Done():
			return false
		case <-ready:
		}
		if claim() {
			wins.Add(1)
			return true
		}
		return false
	})
	if !ok || wins.Load() != 1 {
		t.Fatal("expected one authenticated candidate")
	}
}

type coldTestWriter struct{ bytes.Buffer }

func (w *coldTestWriter) Write(b []byte) (int, error) {
	if len(b) > 4100 {
		return 0, io.ErrShortWrite
	}
	return w.Buffer.Write(b)
}

func TestMeshColdHelloRecords(t *testing.T) {
	for _, rtt := range []time.Duration{time.Millisecond, 200 * time.Millisecond} {
		var w coldTestWriter
		if err := writeColdHello(&w, meshHello{ID: "node", Network: "10.77.0.0/16"}, meshSample{rtt: rtt}); err != nil {
			t.Fatal(err)
		}
		if (w.Len() > 24<<10) != (rtt >= 100*time.Millisecond) {
			t.Fatal("unexpected probe size")
		}
		var h meshHello
		if err := readJSONLimit(&w, &h, 64<<10); err != nil || h.ID != "node" || w.Len() != 0 {
			t.Fatal(err, h.ID)
		}
	}
}
