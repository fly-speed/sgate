package vpn

import "io"

// A batch device returns views into the supplied buffers, preserving individual
// packet boundaries. Implementations may return fewer packets without waiting.
type packetBatchDevice interface {
	ReadPackets([][]byte) (int, error)
}

// A borrowed reader supplies its own segments, valid until the next read.
// Only the dedicated TUN reader may borrow these buffers.
type borrowedPacketReader interface {
	packetBatchDevice
	borrowsPacketBuffers()
}

type devicePacketReader struct {
	borrowed bool
	dev      Device
	batch    packetBatchDevice
	buffers  [][]byte
	pending  error
	tail     [][]byte
}

func newDevicePacketReader(dev Device) *devicePacketReader {
	batch, ok := dev.(packetBatchDevice)
	count := 1
	if ok {
		count = reliableBatchPackets
	}
	buffers := make([][]byte, count)
	if tun, ok := dev.(*TUN); ok {
		if src, ok := tun.backend.(borrowedPacketReader); ok {
			return &devicePacketReader{dev: dev, batch: src, borrowed: true, buffers: buffers}
		}
	}
	arena := make([]byte, count*65535)
	for i := range buffers {
		buffers[i] = arena[i*65535 : (i+1)*65535 : (i+1)*65535]
	}
	return &devicePacketReader{dev: dev, batch: batch, buffers: buffers}
}

// Match a complete timed TUN drain. Only borrowed slots can be extended
// without allocating additional full-size packet buffers.
const meshReadSlots = 24

func (r *devicePacketReader) enableMeshPrefix() {
	if r.borrowed {
		r.buffers = make([][]byte, meshReadSlots)
	}
}

// The server consumes a validated host prefix before the general path.
// Keep all other paths (including GSO and client delivery) at their
// existing limit. Drain any borrowed tail before the next device read
// or a deferred error invalidates its backing storage.
func (r *devicePacketReader) limitFallback(p [][]byte) [][]byte {
	if len(p) > reliableBatchPackets {
		r.tail = p[reliableBatchPackets:]
		return p[:reliableBatchPackets:reliableBatchPackets]
	}
	return p
}

func (r *devicePacketReader) read() ([][]byte, error) {
	if r.tail != nil {
		p := r.tail
		r.tail = nil
		return p, nil
	}
	if r.pending != nil {
		return nil, r.pending
	}
	if !r.borrowed {
		for i := range r.buffers {
			r.buffers[i] = r.buffers[i][:cap(r.buffers[i])]
		}
	}
	var count int
	var err error
	if r.batch != nil {
		count, err = r.batch.ReadPackets(r.buffers)
	} else {
		var n int
		n, err = r.dev.Read(r.buffers[0])
		if n > 0 {
			r.buffers[0] = r.buffers[0][:n]
			count = 1
		}
	}
	if count < 0 || count > len(r.buffers) {
		return nil, io.ErrShortBuffer
	}
	if count > 0 {
		r.pending = err
		return r.buffers[:count], nil
	}
	if err == nil {
		err = io.ErrNoProgress
	}
	return nil, err
}
