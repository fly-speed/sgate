package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

// Only fixed classifications are logged. Never serialize peer-provided errors,
// endpoint URLs, authentication material, or selection nonces/tokens.
func meshErrorClass(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	var app *quic.ApplicationError
	if errors.As(err, &app) {
		if app.Remote {
			return "remote_application_close"
		}
		return "local_application_close"
	}
	if errors.Is(err, net.ErrClosed) {
		return "closed"
	}
	return "transport_or_protocol_error"
}

type overlayEndReason struct{ Stage, Class string }

func (l *overlayLink) noteEnd(stage string, err error) {
	l.endReason.CompareAndSwap(nil, &overlayEndReason{stage, meshErrorClass(err)})
}

type meshLifecycleEvent struct {
	Event      string `json:"event"`
	Node       string `json:"node"`
	Peer       string `json:"peer"`
	Direction  string `json:"direction,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	UptimeMS   int64  `json:"uptime_ms,omitempty"`
	Reason     string `json:"reason,omitempty"`
	DelayMS    int64  `json:"delay_ms,omitempty"`
	UTC        string `json:"utc"`
}

func (m *meshNetwork) logLifecycle(event, peer, direction, protocol string, l *overlayLink, reason string, delay int64) {
	e := meshLifecycleEvent{Event: event, Node: m.s.cfg.Mesh.ID, Peer: peer, Direction: direction, Protocol: protocol, Reason: reason, DelayMS: delay, UTC: time.Now().UTC().Format(time.RFC3339Nano)}
	if l != nil {
		e.Generation = l.trafficGeneration
		e.UptimeMS = time.Since(l.started).Milliseconds()
	}
	raw, _ := json.Marshal(e)
	log.Printf("mesh lifecycle %s", raw)
}
