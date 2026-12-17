package vpn

import (
	"encoding/binary"
	"io"
	"time"
)

// The final retry and first retries under loss pressure can use a
// dedicated reliable stream. This stream never carries
// fresh data or control traffic. The normal writer owns h.reliable. A
// partial record poisons only this send direction; fall back to datagrams
// with the same sequence number so the peer can still deduplicate them.
func (h *meshHistory) sendReliable(frame []byte) bool {
	s := h.reliable
	if s == nil {
		return false
	}
	b := make([]byte, 2+len(frame))
	binary.BigEndian.PutUint16(b, uint16(len(frame)))
	copy(b[2:], frame)
	if s.SetWriteDeadline(time.Now().Add(2*time.Millisecond)) == nil {
		if n, err := s.Write(b); err == nil && n == len(b) {
			return true
		}
	}
	h.reliable = nil
	s.Close()
	return false
}

// The DATAGRAM reader and this reader use the very same receive lock,
// replay window, reverse-route check and delivery callbacks.
func readMeshRepairs(s io.Reader, consume func([][]byte)) {
	var size [2]byte
	var frame [meshSmallMax]byte
	for {
		if _, err := io.ReadFull(s, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n <= meshSmallHeader || n > len(frame) {
			return
		}
		if _, err := io.ReadFull(s, frame[:n]); err != nil || frame[0] != meshSmallType {
			return
		}
		consume([][]byte{frame[:n:n]})
	}
}
