package websocket

import (
	"bytes"
	"io"
	"testing"
)

func TestBufferedBinaryMessageNeverReadsPartialOrControlFrame(t *testing.T) {
	var first, second bytes.Buffer
	w := newTestConn(nil, &first, false)
	if err := w.WriteMessage(BinaryMessage, bytes.Repeat([]byte{1}, 40)); err != nil {
		t.Fatal(err)
	}
	w = newTestConn(nil, &second, false)
	if err := w.WriteMessage(BinaryMessage, bytes.Repeat([]byte{2}, 30)); err != nil {
		t.Fatal(err)
	}
	for _, partial := range []int{0, 1, 3, 10, second.Len() - 1, second.Len()} {
		var wire bytes.Buffer
		wire.Write(first.Bytes())
		wire.Write(second.Bytes()[:partial])
		c := newTestConn(&wire, io.Discard, true)
		_, r, err := c.NextReader()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
		if got := c.BufferedBinaryMessage(); got != (partial == second.Len()) {
			t.Fatalf("partial %d: %v", partial, got)
		}
		wire.Write(second.Bytes()[partial:])
		kind, r, err := c.NextReader()
		if err != nil || kind != BinaryMessage {
			t.Fatal("probe consumed header", err)
		}
		p, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(p, bytes.Repeat([]byte{2}, 30)) {
			t.Fatal("probe consumed payload", err)
		}
	}
	for _, opcode := range []int{TextMessage, PingMessage, PongMessage} {
		var wire bytes.Buffer
		wire.Write(first.Bytes())
		w = newTestConn(nil, &wire, false)
		w.WriteMessage(opcode, []byte{3})
		c := newTestConn(&wire, io.Discard, true)
		_, r, err := c.NextReader()
		if err != nil {
			t.Fatal(err)
		}
		io.ReadAll(r)
		if c.BufferedBinaryMessage() {
			t.Fatal("non-binary frame selected for speculative drain")
		}
	}
}

func TestBufferedBinaryMessageDoesNotSkipActiveDecompressor(t *testing.T) {
	var wire bytes.Buffer
	w := newTestConn(nil, &wire, false)
	w.WriteMessage(BinaryMessage, []byte{1})
	w.WriteMessage(BinaryMessage, []byte{2})
	c := newTestConn(&wire, io.Discard, true)
	_, r, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(r)
	c.readDecompress = true
	if c.BufferedBinaryMessage() {
		t.Fatal("active decompressor selected for buffered draining")
	}
}
