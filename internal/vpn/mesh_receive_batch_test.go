package vpn

import (
	"context"
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

type meshBatchReader struct {
	*recordConnection
	frames [][]byte
}

func (r *meshBatchReader) receiveDatagrams(_ context.Context, dst [][]byte) ([][]byte, error) {
	if len(r.frames) == 0 {
		return nil, io.EOF
	}
	data := append(dst, r.frames...)
	r.frames = nil
	return data, nil
}

func TestMeshReceiveAdjacentBatches(t *testing.T) {
	capture := new(smallCapture)
	sender := &overlayLink{conn: capture, meshQUIC: new(meshQUICMetrics)}
	var small meshSmallSender
	var want []byte
	for _, n := range []int{6, 10, 3, 4, 10} {
		var packets [][]byte
		for i := 0; i < n; i++ {
			p := smallPacket("10.77.1.1", "10.77.2.1")
			p[28] = byte(len(want))
			want = append(want, p[28])
			packets = append(packets, p)
		}
		if count, err := small.send(sender, packets, time.Now()); count != n || err != nil {
			t.Fatal(count, err)
		}
	}
	a, b := net.Pipe()
	defer b.Close()
	f := capture.frames
	// An invalid second frame must leave the first intact and its own
	// sequence eligible for recovery. Duplicate deliveries stay suppressed.
	reader := &meshBatchReader{newRecordConnection(a), [][]byte{f[0], f[1][:len(f[1])-1], f[1], f[1], f[2], f[3], f[4]}}
	l := newOverlayTransportLink(reader, reader.control, &Stats{})
	l.smallBatch = true
	l.meshQUIC = new(meshQUICMetrics)
	l.schedule = new(meshSmallSchedule)
	var sizes []int
	var got []byte
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	l.run(ctx, 1280, nil, nil, func(packets [][]byte) {
		sizes = append(sizes, len(packets))
		for _, p := range packets {
			got = append(got, p[28])
		}
	})
	if !slices.Equal(got, want) || !slices.Equal(sizes, []int{16, 7, 10}) || l.stats.drops.Load() != 1 || l.trafficRX.Load() != uint64(len(want)*92) {
		t.Fatalf("batches %v contents %v drops %d bytes %d", sizes, got, l.stats.drops.Load(), l.trafficRX.Load())
	}
}
