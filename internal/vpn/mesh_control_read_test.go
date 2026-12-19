package vpn

import (
	"bytes"
	"os"
	"testing"
	"time"
)

type meshPartialControl struct {
	controlChannel
	buf   bytes.Buffer
	after int
	until time.Time
}

func (s *meshPartialControl) SetReadDeadline(t time.Time) error { s.until = t; return nil }
func (s *meshPartialControl) Read(p []byte) (int, error) {
	if s.after >= 0 && s.after < len(p) {
		n := s.after
		s.after = -1
		copy(p, s.buf.Next(n))
		return n, os.ErrDeadlineExceeded
	}
	s.after -= len(p)
	return s.buf.Read(p)
}
func TestMeshControlTimeout(t *testing.T) {
	for _, tc := range []string{"before", "header", "body", "silent", "pto", "late", "old", "twice"} {
		t.Run(tc, func(t *testing.T) {
			s := new(meshPartialControl)
			if err := writeJSONLimit(&s.buf, peerMessage{Kind: "mesh-keepalive"}, 4096); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			q := new(meshQUICMetrics)
			q.lastLoss.Store(now.Add(-time.Millisecond).UnixNano())
			q.acked.Store(10)
			r := &meshControlRead{stream: s, metrics: q, deadline: now}
			ok := true
			switch tc {
			case "header":
				s.after = 2
			case "body":
				s.after = 7
			case "silent":
				q.lossACKs.Store(10)
				ok = false
			case "pto":
				q.consecutivePTO.Store(1)
				ok = false
			case "old":
				q.lastLoss.Store(now.Add(-2 * time.Second).UnixNano())
				ok = false
			case "late":
				r.deadline = now.Add(-time.Second)
				ok = false
			}
			var out peerMessage
			err := readJSONLimit(r, &out, 4096)
			if !ok {
				if err != os.ErrDeadlineExceeded || !s.until.IsZero() {
					t.Fatalf("unexpected grace: %v", err)
				}
				return
			}
			if err != nil || out.Kind != "mesh-keepalive" || !s.until.Equal(now.Add(time.Second)) {
				t.Fatalf("invalid frame or deadline: %v", err)
			}
			if tc == "twice" {
				s.after = 0
				if _, err := r.Read(make([]byte, 4)); err != os.ErrDeadlineExceeded {
					t.Fatal("repeated grace")
				}
			}
		})
	}
}
