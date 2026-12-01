package vpn

import "encoding/binary"

// Classify an unfragmented, payload-free ACK without modifying authenticated
// TCP options or checksums. Data, SYN, FIN, RST and URG retain the TCP data queue.
func tcpACKOnly(p []byte) bool {
	if len(p) < 40 || p[0]>>4 != 4 || p[9] != 6 || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
		return false
	}
	h := int(p[0]&15) * 4
	if h < 20 || h+20 > len(p) {
		return false
	}
	n := int(p[h+12]>>4) * 4
	return n >= 20 && h+n == len(p) && p[h+13]&0x3f == 0x10
}
