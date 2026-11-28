package vpn

import (
	"bytes"
	"testing"
	"time"
)

func TestDatagramCreditsPreserveDRRAndProgress(t *testing.T) {
	for _, sizes := range [][]int{{1000, 1000, 1000, 1000}, {1280, 1280, 1000, 1000}, {400, 1500, 900, 1200}} {
		for credits := 1; credits <= 8; credits++ {
			q, reference := newPacketQueue(0), newPacketQueue(0)
			stats := &Stats{}
			now := time.Now()
			for i, size := range sizes {
				p := make([]byte, size)
				p[0] = 0x45
				p[9] = 17
				p[12] = 10
				p[16] = 11
				p[20] = byte(i % 2)
				q.push(p, now, stats)
				reference.push(p, now, stats)
			}
			var storage [4][]byte
			batch := q.popDatagramBatch(storage[:0], now, stats, credits)
			if len(batch) == 0 {
				t.Fatal("admission stalled")
			}
			used := 0
			for _, p := range batch {
				used += (len(p) + fragmentPayload - 1) / fragmentPayload
				if !bytes.Equal(p, reference.pop(now, stats)) {
					t.Fatal("DRR order changed")
				}
			}
			if used > credits && !(len(batch) == 1 && used == 2 && credits == 1) {
				t.Fatalf("credits %d used %d batch %d", credits, used, len(batch))
			}
			for q.len() > 0 {
				if !bytes.Equal(q.pop(now, stats), reference.pop(now, stats)) {
					t.Fatal("remaining DRR order changed")
				}
			}
		}
	}
}
