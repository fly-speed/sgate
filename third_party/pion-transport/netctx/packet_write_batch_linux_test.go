//go:build linux

package netctx

import (
	"errors"
	"golang.org/x/net/ipv4"
	"io"
	"testing"
)

type prefixMessageWriter struct {
	seen     []byte
	calls    int
	terminal error
	zero     bool
}

func (w *prefixMessageWriter) WriteBatch(messages []ipv4.Message, _ int) (int, error) {
	w.calls++
	if w.zero {
		return 0, nil
	}
	n := 1
	if w.calls > 1 {
		n = len(messages)
	}
	for _, m := range messages[:n] {
		w.seen = append(w.seen, m.Buffers[0][0])
	}
	return n, w.terminal
}
func TestUDPMessagesContinueUnsentSuffix(t *testing.T) {
	w := &prefixMessageWriter{}
	m := []ipv4.Message{{Buffers: [][]byte{{1}}}, {Buffers: [][]byte{{2}}}, {Buffers: [][]byte{{3}}}}
	n, e := writeUDPMessages(w, m)
	if e != nil || n != 3 || string(w.seen) != string([]byte{1, 2, 3}) || w.calls != 2 {
		t.Fatal(n, e, w.seen, w.calls)
	}
}
func TestUDPMessagesKeepPartialErrorAndZeroProgress(t *testing.T) {
	terminal := errors.New("deadline")
	m := []ipv4.Message{{Buffers: [][]byte{{1}}}, {Buffers: [][]byte{{2}}}}
	w := &prefixMessageWriter{terminal: terminal}
	n, e := writeUDPMessages(w, m)
	if n != 1 || e != terminal || w.calls != 1 {
		t.Fatal(n, e, w.calls)
	}
	w = &prefixMessageWriter{zero: true}
	n, e = writeUDPMessages(w, m)
	if n != 0 || e != io.ErrNoProgress || w.calls != 1 {
		t.Fatal(n, e, w.calls)
	}
}
