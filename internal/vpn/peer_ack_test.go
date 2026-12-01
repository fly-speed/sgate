package vpn

import "testing"

func TestTCPACKOnlyPreservesDataAndControlOrdering(t *testing.T) {
	for _, tc := range []struct {
		flags   byte
		payload []byte
		ack     bool
	}{{0x10, nil, true}, {0xd0, nil, true}, {0x10, []byte{1}, false}, {0x12, nil, false}, {0x11, nil, false}, {0x14, nil, false}, {0x30, nil, false}} {
		p := tcpSYN(nil, false, tc.flags, tc.payload)
		if tcpACKOnly(p) != tc.ack {
			t.Fatalf("flags %x payload %d", tc.flags, len(tc.payload))
		}
	}
	p := tcpSYN([]byte{1, 1, 1, 1}, false, 0x10, nil)
	if !tcpACKOnly(p) {
		t.Fatal("option-bearing ACK lost its priority")
	}
	p[6] |= 0x20
	if tcpACKOnly(p) {
		t.Fatal("fragment classified as complete ACK")
	}
	if tcpACKOnly([]byte{0x45}) {
		t.Fatal("truncated ACK")
	}
}
