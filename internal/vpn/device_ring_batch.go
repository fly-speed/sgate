package vpn

import "io"

type sendPacketRing interface {
	AllocateSendPacket(int) ([]byte, error)
	SendPacket([]byte)
}

// TUNBatchSnapshot counts logical ready-prefix commits, not measured OS wakeups.
type TUNBatchSnapshot struct {
	WriteBatches  uint64 `json:"write_batches"`
	WritePackets  uint64 `json:"write_packets"`
	MaxWriteBatch uint64 `json:"max_write_batch"`
}

func (d *TUN) BatchSnapshot() TUNBatchSnapshot {
	if backend, ok := d.backend.(interface{ BatchSnapshot() TUNBatchSnapshot }); ok {
		return backend.BatchSnapshot()
	}
	return TUNBatchSnapshot{}
}

// Wintun delivers in allocation order, independently of commit order. Keeping
// the first reservation pending until the rest are committed publishes the
// ready prefix together. Every successful allocation must be committed, even
// when a later allocation fails. No caller buffer is retained or modified.
// API contract: https://git.zx2c4.com/wintun/tree/api/wintun.h
func writeSendRingPackets[S sendPacketRing](ring S, packets [][]byte) (int, error) {
	written := 0
	for len(packets) > 0 {
		batch := packets[:min(len(packets), reliableBatchPackets)]
		for _, p := range batch {
			if len(p) == 0 || len(p) > 65535 {
				return written, io.ErrShortWrite
			}
		}
		var owned [reliableBatchPackets][]byte
		count := 0
		var failure error
		for _, p := range batch {
			buffer, err := ring.AllocateSendPacket(len(p))
			if err != nil {
				failure = err
				break
			}
			copy(buffer, p)
			owned[count] = buffer
			count++
		}
		for i := count - 1; i >= 0; i-- {
			ring.SendPacket(owned[i])
		}
		written += count
		if failure != nil {
			return written, failure
		}
		packets = packets[count:]
	}
	return written, nil
}
