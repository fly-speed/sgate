package vpn

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

type captureUDPBatch struct {
	udpFrameCapture
	frames [][]byte
	calls  int
	fail   error
}

func (c *captureUDPBatch) WriteDatagrams(packets [][]byte) error {
	c.calls++
	for _, p := range packets {
		c.frames = append(c.frames, bytes.Clone(p))
	}
	return c.fail
}
func TestUDPBatchRetainsLegacyFramesAndNeverReplays(t *testing.T) {
	raw := &captureUDPBatch{}
	c := &udpConnection{raw: raw, ctx: context.Background(), stats: &Stats{}}
	packets := [][]byte{bytes.Repeat([]byte{1}, 1014), bytes.Repeat([]byte{2}, 1014), {1, 2, 3}}
	if err := c.SendDatagrams(packets); err != nil {
		t.Fatal(err)
	}
	if raw.calls != 1 || len(raw.frames) != 3 {
		t.Fatal("not one bounded submission")
	}
	for i, p := range packets {
		want, _ := encodeUDPFrame(udpPacket, p)
		if !bytes.Equal(want, raw.frames[i]) {
			t.Fatal("legacy wire frame changed")
		}
	}
	raw.fail = errors.New("submission failed")
	if err := c.SendDatagrams(packets); err != raw.fail || raw.calls != 2 {
		t.Fatal("failed IP batch was replayed", err)
	}
	for i := range packets {
		want, _ := encodeUDPFrame(udpPacket, packets[i])
		if !bytes.Equal(want, raw.frames[i]) {
			t.Fatal("later batch mutated prior wire bytes")
		}
	}
}
