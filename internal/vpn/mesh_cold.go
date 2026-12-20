package vpn

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"time"
)

// Respect configured order. Only hedge TCP-first pairs to the same host.
// A failure advances immediately, while a fast first dial incurs no
// speculative traffic. Keep fallback and live migration policies separate.
func coldPair(ep []string) bool {
	if len(ep) != 2 {
		return false
	}
	a, x, e := meshEndpoint(ep[0])
	b, y, f := meshEndpoint(ep[1])
	return e == nil && f == nil && a == "tcp" && b == "quic" && x == y
}
func (m *meshNetwork) dialEndpoint(ctx context.Context, n MeshMember, endpoint string, retry time.Duration, claim func() bool) bool {
	auth, cancel := context.WithTimeout(ctx, 8*time.Second)
	dial := m.dialTransport
	if dial == nil {
		dial = dialMeshTransport
	}
	m.mu.Lock()
	if m.dialAttempts == nil {
		m.dialAttempts = make(map[string]uint64)
	}
	m.dialAttempts[n.ID]++
	m.mu.Unlock()
	wire, _, _ := meshEndpoint(endpoint)
	m.logLifecycle("dial_start", n.ID, "outbound", wire, nil, "", retry.Milliseconds())
	c, err := dial(auth, n, endpoint, m.s.cfg.Mesh.TLS, m.s.cfg.Stats)
	cancel()
	if err == nil {
		c.endpoint = endpoint
		return m.attachCandidate(ctx, c, n, true, nil, claim)
	}
	if ctx.Err() == nil {
		m.logLifecycle("dial_failed", n.ID, "outbound", wire, nil, meshErrorClass(err), retry.Milliseconds())
		m.mu.Lock()
		if current := m.links[n.ID]; current == nil || current.conn.Context().Err() != nil {
			m.lastError[n.ID] = err.Error()
		}
		m.mu.Unlock()
	}

	return false
}

func (m *meshNetwork) dialColdPair(ctx context.Context, n MeshMember, ep []string, retry time.Duration) (bool, int) {
	return raceMeshHello(ctx, 1500*time.Millisecond, func(ctx context.Context, index int, claim func() bool) bool {
		return m.dialEndpoint(ctx, n, ep[index], retry, claim)
	})
}

// Stagger up to four TCP sockets to sample independent source ports on slow paths.
// QUIC follows if neither TCP hello completes. The winner owns its context
// until disconnect. All workers are joined before starting another round.
func raceMeshHello(ctx context.Context, delay time.Duration, run func(context.Context, int, func() bool) bool) (bool, int) {
	var won atomic.Bool
	winner := -1
	const tcpAttempts = 4
	var children [tcpAttempts + 1]context.Context
	var stop [len(children)]context.CancelFunc
	for i := range children {
		children[i], stop[i] = context.WithCancel(ctx)
		defer stop[i]()
	}
	done := make(chan bool, len(children))
	advance := make(chan struct{})
	for i, c := range children {
		go func() {
			if i > 0 {
				wait := time.Duration(i) * delay / 5
				if i == tcpAttempts {
					wait = delay * 2
				}
				timer := time.NewTimer(wait)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-advance:
					if i < tcpAttempts {
						done <- false
						return
					}
				case <-c.Done():
					done <- false
					return
				}
			}
			if c.Err() != nil || won.Load() {
				done <- false
				return
			}
			ok := run(c, i/tcpAttempts, func() bool {
				if c.Err() != nil || !won.CompareAndSwap(false, true) {
					return false
				}
				winner = i / tcpAttempts
				for j, cancel := range stop {
					if j != i {
						cancel()
					}
				}
				return true
			})
			if i == 0 && !won.Load() {
				close(advance)
			}
			done <- ok
		}()
	}
	connected := false
	for range children {
		connected = <-done || connected
	}
	return connected, winner
}

// Split the optional long-haul hello across normal control records. The
// receiver already reads a length-delimited JSON message (64 KiB maximum).
type meshHelloWriter struct{ io.Writer }

func (w meshHelloWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := w.Writer.Write(p[:min(4096, len(p))])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
		p = p[n:]
	}
	return total, nil
}

func writeColdHello(st io.Writer, h meshHello, s meshSample) error {
	if s.rtt < 100*time.Millisecond {
		return writeJSONLimit(st, h, 64<<10)
	}
	// The receiver consumes but never echoes the padding. Its hello confirms
	// delivery, so TCP_INFO already reflects repairs on this particular path.
	return writeJSONLimit(meshHelloWriter{st}, struct {
		meshHello
		Sample string `json:"path_sample"`
	}{h, strings.Repeat("0", 40<<10)}, 64<<10)
}

// A lossy socket remains usable if the other candidates cannot connect.
// Bound the preference wait to leave ample time for the access proof.
func waitColdTCP(ctx context.Context, s meshSample) bool {
	if s.lost == 0 || s.rtt < 100*time.Millisecond {
		return true
	}
	timer := time.NewTimer(min(1600*time.Millisecond, 7*s.rtt))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
