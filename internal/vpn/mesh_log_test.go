package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestMeshErrorClassificationDoesNotExposeRemoteText(t *testing.T) {
	secret := "KEY-secret-selection-nonce"
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New(secret), "transport_or_protocol_error"},
		{&quic.ApplicationError{Remote: true, ErrorMessage: secret}, "remote_application_close"},
		{context.DeadlineExceeded, "timeout"}, {context.Canceled, "canceled"}, {io.EOF, "eof"},
	} {
		if got := meshErrorClass(tc.err); got != tc.want || strings.Contains(got, secret) {
			t.Fatalf("classification=%q want %q", got, tc.want)
		}
	}
}
func TestOverlayEndReasonKeepsFirstCause(t *testing.T) {
	l := &overlayLink{}
	l.noteEnd("control_read", context.DeadlineExceeded)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.noteEnd("packet_receive", io.EOF) }()
	}
	wg.Wait()
	if r := l.endReason.Load(); r.Stage != "control_read" || r.Class != "timeout" {
		t.Fatalf("lost first cause: %+v", r)
	}
}
func TestMeshLifecycleLogUsesSafeFields(t *testing.T) {
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)
	m := &meshNetwork{s: &Server{cfg: Config{Mesh: &MeshConfig{ID: "local", Members: []MeshMember{{ID: "remote", Key: "DO-NOT-LOG"}}}}}}
	l := &overlayLink{trafficGeneration: 7, started: time.Now(), selectionID: "SECRET-SELECTION", dialEndpoint: "quic://SECRET-ENDPOINT"}
	m.logLifecycle("disconnected", "remote", "outbound", "quic", l, "control_read:timeout", 0)
	line := out.String()
	for _, secret := range []string{"DO-NOT-LOG", "SECRET-SELECTION", "SECRET-ENDPOINT"} {
		if strings.Contains(line, secret) {
			t.Fatal("secret in log")
		}
	}
	at := strings.Index(line, "mesh lifecycle ")
	if at < 0 {
		t.Fatal("missing event")
	}
	var got meshLifecycleEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(line[at+len("mesh lifecycle "):])), &got); err != nil {
		t.Fatal(err)
	}
	if got.Generation != 7 || got.Node != "local" || got.Peer != "remote" || got.Reason != "control_read:timeout" || got.UTC == "" {
		t.Fatalf("incomplete event: %+v", got)
	}
}
