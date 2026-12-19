package vpn

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestMeshDrainPacking(t *testing.T) {
	for _, mode := range []string{"path", "wide", "base", "pto", "fallback", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			m := new(meshQUICMetrics)
			m.mtu.Store(1450)
			c := new(smallCapture)
			l := &overlayLink{conn: c, meshQUIC: m, pathBatch: true, wideBatch: true, queue: make(chan *overlayPacket, 512)}
			fit := 14
			switch mode {
			case "wide":
				l.pathBatch = false
				fit = 12
			case "base":
				l.wideBatch = false
				fit = 11
			case "pto":
				m.consecutivePTO.Store(1)
				fit = 12
			case "fallback":
				m.pathFallback.Store(1)
				fit = 12
			}
			for i := 0; i < 512; i++ {
				p := smallPacket("10.77.4.1", "10.77.3.1")
				if mode == "mixed" && i%4 == 1 {
					p = append(p, make([]byte, 32)...)
					binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
					binary.BigEndian.PutUint16(p[24:], uint16(len(p)-20))
				}
				binary.BigEndian.PutUint16(p[28:], uint16(i))
				packet := &overlayPacket{n: len(p)}
				copy(packet.data[:], p)
				l.queue <- packet
			}
			var carry meshCarry
			var s meshSmallSender
			var q [16]*overlayPacket
			now := time.Unix(200, 0)
			for len(l.queue) > 0 {
				prefix := carry.take(q[:])
				q[prefix] = <-l.queue
				n := prefix + collectMeshACKBatch(context.Background(), l.queue, q[prefix:], 0, nil)
				if n == 16 && len(l.queue) >= 16 {
					n = carry.pack(q[:n], l.smallFrameLimit())
				}
				var packets [][]byte
				for _, item := range q[:n] {
					packets = append(packets, item.data[:item.n])
				}
				for len(packets) > 0 {
					used, err := s.send(l, packets, now)
					if used == 0 || err != nil {
						t.Fatal(used, err)
					}
					packets = packets[used:]
				}
			}
			var w meshSmallWindow
			total := 0
			for _, f := range c.frames {
				if len(f) > l.smallFrameLimit() {
					t.Fatal("oversize")
				}
				packets, ok := w.decode(f, 1280, nil, m)
				if !ok {
					t.Fatal("invalid")
				}
				for _, p := range packets {
					if int(binary.BigEndian.Uint16(p[28:])) != total {
						t.Fatal("out of order", total)
					}
					total++
				}
			}
			t.Logf("packets=%d frames=%d", total, len(c.frames))
			if total != 512 || len(c.frames) > 64 || mode != "mixed" && len(c.frames) > (512+fit-1)/fit+1 {
				t.Fatal("drain efficiency")
			}
		})
	}
}

func TestMeshDrainPackingBypass(t *testing.T) {
	for _, mode := range []string{"urgent", "redirect", "dns", "large", "tcp", "fits"} {
		t.Run(mode, func(t *testing.T) {
			var items [reliableBatchPackets]*overlayPacket
			p := smallPacket("10.77.1.1", "10.77.3.1")
			for i := range items {
				item := &overlayPacket{n: len(p)}
				copy(item.data[:], p)
				items[i] = item
			}
			last := items[len(items)-1]
			switch mode {
			case "urgent":
				last.urgent = true
			case "redirect":
				last.redirects = 1
			case "dns":
				binary.BigEndian.PutUint16(last.data[22:], 53)
			case "tcp":
				last.data[9] = 6
			case "large", "fits":
				for _, item := range items {
					item.n = 60
					if mode == "large" {
						item.n = 200
					}
					binary.BigEndian.PutUint16(item.data[2:], uint16(item.n))
					binary.BigEndian.PutUint16(item.data[24:], uint16(item.n-20))
				}
			}
			before := items
			var carry meshCarry
			if n := carry.pack(items[:], meshSmallMax); n != len(items) || carry.n != 0 || items != before {
				t.Fatal("unexpected carry", n, carry.n)
			}
		})
	}
}
