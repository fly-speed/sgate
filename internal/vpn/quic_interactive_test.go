package vpn

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestInteractiveQUICDuplex(t *testing.T) {
	server, cfg, remote := fixture(t, 4)
	local, _, _ := startClient(t, cfg)
	await(t, "authenticated VPN", func() bool { return cfg.Stats.Snapshot().Active == 1 })
	for idx, protocol := range []byte{1, 17, 17} {
		for _, out := range []bool{true, false} {
			a, b, src, dst := local, remote, "10.77.0.2", "8.8.8.8"
			if !out {
				a, b, src, dst = remote, local, dst, src
			}
			p := ipPacket(src, dst, 84)
			p[6], p[7], p[9], p[10], p[11] = 0, 0, protocol, 0, 0
			binary.BigEndian.PutUint16(p[10:], testChecksum(p[:20]))
			if protocol == 17 {
				binary.BigEndian.PutUint16(p[20:], 50000)
				binary.BigEndian.PutUint16(p[22:], 53)
				if !out {
					copy(p[20:24], []byte{0, 53, 200, 0})
				}
				if idx == 2 && out {
					binary.BigEndian.PutUint16(p[22:], 443)
				}
				if idx == 2 && !out {
					binary.BigEndian.PutUint16(p[20:], 443)
				}
			}
			a.out <- p
			receivePacket(t, b, p)
		}
	}
	for _, s := range []*Stats{cfg.Stats, server.cfg.Stats} {
		await(t, "two reliable packets per direction", func() bool {
			v := s.Snapshot()
			return v.InteractiveTX == 2 && v.InteractiveRX == 2 && v.InteractiveFallback == 0
		})
	}
}
func TestInteractiveBounds(t *testing.T) {
	q := interactiveQueue{frames: make(chan []byte, 8)}
	now := time.Now()
	p := make([]byte, 28)
	p[0], p[9] = 0x45, 1
	binary.BigEndian.PutUint16(p[2:], 28)
	for i := 0; i < 8; i++ {
		if !q.enqueue(p, now) {
			t.Fatal("burst rejected")
		}
	}
	if q.enqueue(p, now.Add(time.Second/64)) {
		t.Fatal("overflow")
	}
	frame := <-q.frames
	if q.enqueue(p, now.Add(time.Second/64)) || !q.enqueue(p, now.Add(time.Second/32)) {
		t.Fatal("incorrect rate limit")
	}
	p[6] = 0x20
	if interactiveIP(p) || !interactiveIP(frame[2:]) {
		t.Fatal("fragment or alias")
	}
	for _, bad := range [][]byte{{0, 27}, {5, 1}, frame[:10], append([]byte{0, 28}, p...)} {
		if readInteractive(bytes.NewReader(bad), 1280, func([]byte) error { t.Fatal("invalid packet delivered"); return nil }) == nil {
			t.Fatal("expected error")
		}
	}
}
