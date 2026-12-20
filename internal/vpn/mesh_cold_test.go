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

type coldConfirmStream struct {
	controlChannel
	replies  bytes.Buffer
	requests bytes.Buffer
	delays   int
}

func (s *coldConfirmStream) SetDeadline(time.Time) error { return nil }
func (s *coldConfirmStream) Read(p []byte) (int, error)  { return s.replies.Read(p) }
func (s *coldConfirmStream) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("mesh-prefer-ping")) && s.delays > 0 {
		s.delays--
		time.Sleep(150 * time.Millisecond)
	}
	return s.requests.Write(p)
}
func TestMeshColdConfirmTCP(t *testing.T) {
	for _, tc := range []struct {
		recovering bool
		delays     int
		want       bool
	}{{true, 1, true}, {true, 2, false}, {false, 1, false}, {false, 0, true}} {
		s := &coldConfirmStream{delays: tc.delays}
		for i, k := range []string{"ready", "pong", "pong", "pong", "committed"} {
			seq := 0
			if i > 0 && i < 4 {
				seq = i - 1
			}
			if err := writeJSON(&s.replies, meshPreferenceMessage{"mesh-prefer-" + k, seq}); err != nil {
				t.Fatal(err)
			}
		}
		err := meshPreferenceExchange(context.Background(), s, true, 0, 100*time.Millisecond, nil, tc.recovering)
		if (err == nil) != tc.want || bytes.Contains(s.requests.Bytes(), []byte("mesh-prefer-commit")) != tc.want {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestMeshColdLossBins(t *testing.T) {
	var w meshTrend
	w.prev.rtt = 180 * time.Millisecond
	w.history[5] = meshSample{sent: 18, lost: 3}
	if w.coldLoss() {
		t.Fatal("single burst")
	}
	w.history[4] = w.history[5]
	if !w.coldLoss() {
		t.Fatal("missed loss")
	}
	w.history[5].bytes = 1 << 20
	if w.coldLoss() {
		t.Fatal("fast path")
	}
}
