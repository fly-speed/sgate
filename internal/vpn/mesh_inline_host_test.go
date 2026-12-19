package vpn

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

type prefixDevice struct{ limit, calls int }

func (d *prefixDevice) tryMeshHost(p [][]byte) int { d.calls++; return min(len(p), d.limit) }

func TestMeshInlineHost(t *testing.T) {
	for _, mode := range []string{"full", "partial", "busy", "locked", "unknown", "stale", "damaged", "duplicate", "gap", "no-authority", "expired", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			s := &Server{cfg: Config{Mesh: &MeshConfig{}}}
			s.mesh = &meshNetwork{s: s}
			s.mesh.routes.Store(&meshRouteTable{})
			dev := &prefixDevice{limit: 2}
			l := &overlayLink{meshNext: "a", meshServer: s, stats: &Stats{}, transitCache: new(meshHostBatch), schedule: new(meshSmallSchedule), meshQUIC: new(meshQUICMetrics), inlineHost: dev, routing: true}
			var w meshSmallWindow
			w.accept(1)
			p := smallPacket("10.77.1.1", "10.77.3.1")
			q := smallPacket("10.77.2.1", "10.77.3.1")
			q[28] = 9
			l.transitCache.refresh(s)
			l.transitCache.remember(meshHostPair(p), nil, time.Time{})
			if mode != "unknown" {
				l.transitCache.remember(meshHostPair(q), nil, time.Time{})
			}
			seq := uint64(2)
			switch mode {
			case "busy":
				dev.limit = 0
			case "locked":
				s.writeMu.Lock()
				defer s.writeMu.Unlock()
			case "partial":
				dev.limit = 1
			case "duplicate":
				seq = 1
			case "gap":
				seq = 3
			case "stale":
				s.mesh.routes.Store(&meshRouteTable{})
			case "damaged":
				q[2] = 255
			case "no-authority", "expired", "replaced":
				e := &l.transitCache.entries[1]
				e.inbound = l
				e.relay = "a"
				if mode == "expired" {
					l.inlineRelayID = "a"
					a, b := net.Pipe()
					defer a.Close()
					defer b.Close()
					l.conn = newRecordConnection(a)
					e.until = time.Now().Add(-time.Second)
				}
				if mode == "replaced" {
					l.inlineRelayID = "a"
					e.inbound = &overlayLink{}
				}
			}
			b := make([]byte, meshSmallHeader)
			b[0] = meshSmallType
			binary.BigEndian.PutUint64(b[2:], seq)
			b = append(append(b, p...), q...)
			before := w
			ok := l.tryTransit(b, 1280, &w)
			if mode != "full" && mode != "partial" {
				if ok || before != w || len(l.inlineSuffix) != 0 || dev.calls != 0 && mode != "busy" {
					t.Fatal("committed rejected batch")
				}
				return
			}
			if ok != (mode == "full") || dev.calls != 1 || w.high != 2 || l.trafficRX.Load() != 184 {
				t.Fatal("prefix commit")
			}
			if got, valid := w.decode(b, 1280, nil, l.meshQUIC); !valid || len(got) != 0 {
				t.Fatal("redelivered prefix")
			}
			if mode == "partial" && (len(l.inlineSuffix) != 1 || l.inlineSuffix[0][28] != 9) {
				t.Fatal("incorrect suffix")
			}
		})
	}
}

func TestMeshMixedHandoff(t *testing.T) {
	s := &Server{cfg: Config{Mesh: &MeshConfig{}}}
	s.mesh = &meshNetwork{s: s}
	s.mesh.routes.Store(&meshRouteTable{})
	d := &prefixDevice{limit: 1}
	l := &overlayLink{meshNext: "a", meshServer: s, stats: &Stats{}, transitCache: new(meshHostBatch), schedule: new(meshSmallSchedule), meshQUIC: new(meshQUICMetrics), inlineHost: d, routing: true, trafficGeneration: 42}
	out := &overlayLink{ctx: context.Background(), meshNext: "d", smallBatch: true, routing: true, queue: make(chan *overlayPacket, 4), stats: l.stats}
	var w meshSmallWindow
	w.accept(1)
	p := smallPacket("10.77.1.1", "10.77.3.1")
	q := smallPacket("10.77.1.1", "10.77.4.1")
	l.transitCache.refresh(s)
	l.transitCache.remember(meshHostPair(p), nil, time.Time{})
	l.transitCache.remember(meshHostPair(q), out, time.Time{})
	f := make([]byte, meshSmallHeader)
	f[0] = meshSmallType
	binary.BigEndian.PutUint64(f[2:], 2)
	for i, b := range [][]byte{p, q, p, q} {
		b[28] = byte(i)
		f = append(f, b...)
	}
	if l.tryTransit(f, 1280, &w) || len(l.inlineSuffix) != 1 || l.inlineSuffix[0][28] != 2 || len(out.queue) != 2 {
		t.Fatal("partial local write")
	}
	retry := append([]byte(nil), f...)
	clear(f)
	if l.inlineSuffix[0][28] != 2 {
		t.Fatal("unwritten suffix retained borrowed QUIC storage")
	}
	for _, id := range []byte{1, 3} {
		x := <-out.queue
		if x.data[28] != id || x.ingressGeneration != 42 || x.data[8]+1 != q[8] {
			t.Fatal("transit identity or order")
		}
		overlayPackets.Put(x)
	}
	if got, ok := w.decode(retry, 1280, nil, l.meshQUIC); !ok || len(got) != 0 {
		t.Fatal("retry replayed")
	}
	for _, p := range l.inlinePackets {
		if p != nil {
			t.Fatal("retained frame")
		}
	}
}
