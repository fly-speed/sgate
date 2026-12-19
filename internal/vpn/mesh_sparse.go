package vpn

import (
	"encoding/binary"
	"io"
	"time"
)

// Sparse messages may never have a subsequent packet to reveal a hole.
// Keep them off both the bulk stream and the repair feedback stream.
// Only the overlay writer owns this state. No periodic timers or queue.
type meshSparseWriter struct {
	stream controlChannel
	next   time.Time
	buf    [2 + headerSize + repairLimit]byte
}

func sparseMeshIP(p []byte) bool {
	return len(p) >= 28 && len(p) <= repairLimit && p[0] == 0x45 &&
		(p[9] == 1 || p[9] == 17) && binary.BigEndian.Uint16(p[6:])&0x3fff == 0 &&
		int(binary.BigEndian.Uint16(p[2:])) == len(p)
}

// Limit stream traffic to 25 packets/s per adjacent peer, burst four.
// A partial write retires only this send direction. DATAGRAM fallback uses
// the exact same sequence, even if Write returned the full size and an error.
func (w *meshSparseWriter) send(p []byte, r *meshRepairSender, now time.Time, fallback func([]byte) error) (bool, error) {
	const step = 40 * time.Millisecond
	if w.stream == nil || !sparseMeshIP(p) || w.next.Sub(now) > 3*step {
		return false, nil
	}
	if now.After(w.next) {
		w.next = now
	}
	w.next = w.next.Add(step)
	r.seq++
	n := headerSize + len(p)
	binary.BigEndian.PutUint16(w.buf[:], uint16(n))
	err := fragmentsBuffer(p, repairFlag|r.seq, func(frame []byte) error {
		if w.stream.SetWriteDeadline(now.Add(2*time.Millisecond)) == nil {
			if k, e := w.stream.Write(w.buf[:2+n]); e == nil && k == 2+n {
				return nil
			}
		}
		w.stream.Close()
		w.stream = nil
		return fallback(frame)
	}, w.buf[2:])
	return true, err
}

func readMeshSparse(r io.Reader, consume func([][]byte)) {
	var size [2]byte
	var buf [headerSize + repairLimit]byte
	var group [1][]byte
	for {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < headerSize+28 || n > len(buf) {
			return
		}
		frame := buf[:n:n]
		if _, err := io.ReadFull(r, frame); err != nil {
			return
		}
		id := binary.BigEndian.Uint64(frame[2:])
		if frame[0] != 1 || frame[1] != 0 || id <= repairFlag || id&repairCopy != 0 ||
			int(binary.BigEndian.Uint16(frame[10:])) != n-headerSize || frame[12] != 0 || frame[13] != 1 || !sparseMeshIP(frame[headerSize:]) {
			return
		}
		group[0] = frame
		consume(group[:])
	}
}
