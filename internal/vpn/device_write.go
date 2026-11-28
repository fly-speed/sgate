package vpn

import "io"

// WritePackets consumes borrowed IP packets synchronously, without modifying
// them. The count is logical IP packets, independent of GRO wire-byte savings.
type packetBatchWriter interface {
	WritePackets([][]byte) (int, error)
}

func writeDevicePackets(dev Device, packets [][]byte) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	if batch, ok := dev.(packetBatchWriter); ok {
		n, err := batch.WritePackets(packets)
		if n < 0 || n > len(packets) {
			return 0, io.ErrShortWrite
		}
		if err == nil && n != len(packets) {
			err = io.ErrShortWrite
		}
		return n, err
	}
	for i, packet := range packets {
		n, err := dev.Write(packet)
		if err == nil && n != len(packet) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return i, err
		}
	}
	return len(packets), nil
}
func (d *TUN) WritePackets(packets [][]byte) (int, error) {
	if batch, ok := d.backend.(packetBatchWriter); ok {
		return batch.WritePackets(packets)
	}
	// An ordinary TUN Write is one datagram; concatenating IP packets here would
	// corrupt boundaries. Non-offload and non-Linux devices retain that behavior.
	for i, packet := range packets {
		n, err := d.Write(packet)
		if err == nil && n != len(packet) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return i, err
		}
	}
	return len(packets), nil
}
