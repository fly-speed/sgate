package vpn

import (
	"time"
)

// TCP writes have their own bounded worker and queue. An outer reliable stream
// under backpressure must not stall UDP, ICE quality probes or peer control.
func (l *overlayLink) sendTCPPackets() {
	defer l.conn.CloseWithError(0, "peer TCP sender stopped")
	var owned [reliableBatchPackets]*overlayPacket
	var storage [reliableBatchPackets][]byte
	limit := min(len(owned), l.packetPipe.batchBytes()/(1500+3))
	for {
		select {
		case <-l.conn.Context().Done():
			return
		case first := <-l.tcpQueue:
			owned[0] = first
			n := 1

		drain:
			for n < limit {
				select {
				case owned[n] = <-l.tcpQueue:
					n++
				default:
					break drain
				}
			}
			packets := storage[:0]
			for _, p := range owned[:n] {
				data := p.data[:p.n]
				if l.allow != nil && !l.allow(data) {
					l.stats.drops.Add(1)
					continue
				}
				packets = append(packets, data)
			}
			began := time.Now()
			err := l.packetPipe.sendIPs(packets)
			storeMax(&l.stats.directWriteWait, uint64(time.Since(began)))
			if err == nil {
				for _, p := range packets {
					l.stats.directTX.Add(uint64(len(p)))
				}
			}
			for _, p := range owned[:n] {
				overlayPackets.Put(p)
			}
			clear(owned[:n])
			clear(storage[:])
			if err != nil {
				return
			}
		}
	}
}
