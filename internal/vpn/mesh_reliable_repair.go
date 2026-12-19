package vpn

import (
	"bufio"
	"encoding/binary"
	"io"
	"time"
)

// The final retry and first retries under loss pressure can use a
// dedicated reliable stream. This stream never carries
// fresh data. A negotiated marker reports the final batch number. The normal writer owns h.reliable. A
// partial record poisons only this send direction; fall back to datagrams
// with the same sequence number so the peer can still deduplicate them.
func (h *meshHistory) sendReliable(frame []byte) bool {
	return h.writeRecords(frame)
}

// Each record keeps its own sequence and length, even across partial reads.
func (h *meshHistory) writeRecords(frames ...[]byte) bool {
	s := h.reliable
	if s == nil {
		return false
	}
	size := 0
	for _, frame := range frames {
		if len(frame) > meshSmallMax {
			return false
		}
		if len(frame) > 0 {
			size += 2 + len(frame)
		}
	}
	if size == 0 {
		return false
	}
	if cap(h.record) < size {
		h.record = make([]byte, max(2+meshSmallMax, size))
	}
	b := h.record[:0]
	for _, frame := range frames {
		if len(frame) > 0 {
			b = binary.BigEndian.AppendUint16(b, uint16(len(frame)))
			b = append(b, frame...)
		}
	}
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
	readMeshRepairRecords(s, consume, nil)
}

const meshTailType = 6

// Only the link writer touches the repair stream and history. Route
// publication and idle timeout can both signal the same final sequence.
// This sends no payload. Retries still require explicit authenticated
// feedback and validation against the selected or draining route.
func (h *meshHistory) markTail(l *overlayLink, seq uint64, now time.Time) {
	if h != nil && seq > h.marked && h.sendWitness(l, seq, now) {
		h.marked = seq
		h.drainACK = l.meshQUIC.acked.Load()
		h.drainProgress = time.Time{}
	}
}

func (h *meshHistory) sendWitness(l *overlayLink, seq uint64, now time.Time) bool {
	if !h.witness || h.reliable == nil || seq == 0 || (l.ctx != nil && l.ctx.Err() != nil) {
		return false
	}
	f := &h.cache[seq%meshHistorySize]
	if f.seq != seq || now.Before(f.when) || now.Sub(f.when) >= meshDrainTTL {
		return false
	}
	var mark [9]byte
	mark[0] = meshTailType
	binary.BigEndian.PutUint64(mark[1:], seq)
	if !h.sendReliable(mark[:]) {
		return false
	}
	h.lastHintSeq = seq
	h.lastHint = now
	l.meshQUIC.tailSent.Add(1)
	return true
}

// Only accept witnesses on the negotiated, authenticated repair stream.
// A marker cannot advance the replay window or stand in for data. A lost
// request gets the same bounded rechecks as a witnessed interior gap.
func (w *meshSmallWindow) tailGap(l *overlayLink, seq uint64, now time.Time) bool {
	if seq <= w.high || seq <= w.witnessed || seq == ^uint64(0) || seq-w.high > 128 || w.count == len(w.checks) {
		return false
	}
	first := max(w.high, w.witnessed) + 1
	if seq-w.high > 64 {
		// A marker is not a packet. Require an actual preceding frame,
		// no outstanding interior hole, and room for both bounded checks.
		if w.high == 0 || w.witnessed > w.high || w.count+2 > len(w.checks) ||
			w.high > w.checked && (w.high-w.checked > 64 || !w.contiguousAfterCheck()) {
			return false
		}
		w.witnessed, w.checked = seq, seq
		w.trackSplitGap(l, now, first, seq)
		l.meshQUIC.tailRequests.Add(1)
		return true
	}
	w.witnessed = seq
	// Never jump over a still unreported interior hole. The marker is
	// not a data frame and must not shift the replay horizon.
	if w.high <= w.checked || w.high-w.checked <= 64 && w.contiguousAfterCheck() {
		w.checked = seq
	}
	w.trackGap(l, now, first, seq)
	l.meshQUIC.tailRequests.Add(1)
	return true
}

func readMeshRepairRecords(s io.Reader, consume func([][]byte), mark func(uint64)) {
	readMeshRecords(s, consume, mark, false)
}

// Feedback goes through consume as a single record, under the same receive
// lock and sequence-range validation as a DATAGRAM. Never read ahead across
// a marker or a request when merging two payload records.
func readMeshRecords(s io.Reader, consume func([][]byte), mark func(uint64), confirm bool) {
	// Batch only records already resident in this read. Waiting for a
	// second record would stall the last repair on a retiring route.
	r := bufio.NewReaderSize(s, 2*(meshSmallMax+2)+11) // two records plus a tail marker
	var group [2][]byte
	for {
		header, err := r.Peek(2)
		if err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(header))
		marker := n == 9 && mark != nil
		if !marker && (n <= meshSmallHeader || n > meshSmallMax) {
			return
		}
		size := n + 2
		b, err := r.Peek(size)
		if err != nil {
			return
		}
		if marker {
			if b[2] != meshTailType {
				return
			}
			mark(binary.BigEndian.Uint64(b[3:size]))
		} else {
			if b[2] != meshSmallType && !(confirm && n == 17 && b[2] == meshGapType) {
				return
			}
			group[0] = b[2:size:size]
			count := 1
			// Do not let data overtake a marker, even on a coalesced read.
			if b[2] == meshSmallType && r.Buffered() >= size+3 {
				all, _ := r.Peek(r.Buffered())
				k := int(binary.BigEndian.Uint16(all[size:]))
				if k > meshSmallHeader && k <= meshSmallMax && size+2+k <= len(all) && all[size+2] == meshSmallType {
					group[1] = all[size+2 : size+2+k : size+2+k]
					count++
					size += 2 + k
				}
			}
			consume(group[:count])
		}
		r.Discard(size)
	}
}

func (w *meshSmallWindow) contiguousAfterCheck() bool {
	for n := w.checked + 1; n <= w.high; n++ {
		if w.seen[n%256] != n {
			return false
		}
	}
	return true
}

// A missing run has no later witness until the first DATAGRAM gets
// through. Report only the previous sequence on the negotiated stream.
// One full batch of separation reduces false gaps from stream reordering.
// Reuse the writer turn, never poll or delay fresh packets for a marker.
func (h *meshHistory) hintBurst(l *overlayLink, seq uint64, now time.Time) {
	h.hintTail(l, seq, now, false)
}

func (h *meshHistory) hintTail(l *overlayLink, seq uint64, now time.Time, switching bool) {
	if !h.witness || h.reliable == nil || seq <= h.lastHintSeq || (!switching && seq-h.lastHintSeq < 5) ||
		now.Sub(h.lastHint) < 40*time.Millisecond || h.busy() || len(l.queue) != 0 {
		return
	}
	m := l.meshQUIC
	if !meshRecentBurst(m, now) || m.consecutivePTO.Load() != 0 || (!switching && !repairRoom(m)) || (switching && !meshSwitchCredit(m)) {
		return
	}
	// An active writer must not acquire retirement credit or reset
	// the ACK baseline. Share only the witness wire format.
	// An active stream can still have its newest frame in flight. At
	// pre-switch, include a quiet tail once its own feedback budget
	// has elapsed. A later retirement still takes the normal ACK snapshot.
	if switching {
		f := &h.cache[seq%meshHistorySize]
		if f.seq == seq && now.Sub(f.when) >= meshRetryDelay(l) {
			h.sendWitness(l, seq, now)
			return
		}
	}
	// A pre-switch writer may stop before five more sequences arrive.
	// Waive that stride only for the quiet tail above. An in-flight
	// predecessor keeps the normal spacing and cannot repeat a hint.
	if seq-h.lastHintSeq >= 5 {
		h.sendWitness(l, seq-1, now)
	}
}

// Only the writer owns the stream. On a short write, restore the wire tag
// before falling back to DATAGRAM without consuming another request slot.
func (h *meshHistory) sendConfirm(b []byte) bool {
	if h == nil || !h.confirm || len(b) != 17 || (b[0] != meshConfirmTag && b[0] != meshFirstConfirmTag) {
		return false
	}
	first := b[0] == meshFirstConfirmTag
	b[0] = meshGapType
	sent := h.sendReliable(b)
	if first && h.metrics != nil {
		if sent {
			h.metrics.gapFirstStream.Add(1)
		} else {
			h.metrics.gapFirstFallback.Add(1)
		}
	}
	return sent
}
