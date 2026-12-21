package vpn

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Seed both endpoints before the first advertisement. The cost owner
// reconciles them as usual. A handshake spike must not price out a direct
// connection for an entire cooldown.
func (q *meshQuality) seedWAN(rtt time.Duration) {
	if rtt < 100*time.Millisecond {
		return
	}
	c := meshBaseCost + int(min(250, rtt.Milliseconds()))
	q.outgoing = meshMetric{Cost: c, Score: c, Seq: 1}
}

type meshHostPolicy struct {
	window, good        int
	lastLoss            time.Time
	innerCubic, sampled bool
	clean               int
}

// loss is the local retransmission ratio in basis points, or -1 when
// inconclusive. Sparse evidence already requires multiple intervals.
func (p *meshHostPolicy) observe(ms, loss int, now time.Time) {
	target := 0
	if ms >= 100 || p.window != 0 && ms >= 80 {
		target = 128
		if loss >= 400 {
			target = 384
		} else if loss >= 200 {
			target = 192
		}
	}
	if target >= 192 {
		p.lastLoss = now
	}
	if target >= p.window {
		p.window = target
		p.good = 0
		return
	}
	if target != 0 && loss < 0 && now.Sub(p.lastLoss) < 2*time.Minute {
		p.good = 0
		return
	}
	p.good++
	if p.good >= 5 {
		p.window = target
		p.good = 0
	}
}

// Use long RTT to seed a new socket before dense loss samples exist.
// Ignore idle intervals. Require sustained clean delivery before reverting.
func (p *meshHostPolicy) observeQUIC(ms, loss int) {
	if ms <= 0 {
		return
	}
	if !p.sampled && ms >= 140 {
		p.innerCubic = true
	}
	if loss < 0 {
		return
	}
	p.sampled = true
	switch {
	case ms >= 100 && loss >= 300:
		p.innerCubic = true
		p.clean = 0
	case ms < 80 || loss < 100:
		if p.innerCubic {
			p.clean++
			if p.clean >= 8 {
				p.innerCubic = false
				p.clean = 0
			}
		}
	default:
		p.clean = 0
	}
}

// Negative policy values never become initcwnd arguments. Zero removes
// an owned route, and positive values retain the TCP transport policy.
const meshInnerCubic = -1

// An explicit peer override also applies before sampling. The destination must still be a
// current, authenticated, single-hop QUIC peer with reliable TCP streams.
func (l *overlayLink) hostPolicy(id, cubicPeer string) int {
	if id != "" && (id == cubicPeer || l.quality.host.innerCubic) && l.wire == "quic" && l.meshTCP != nil && l.meshQUIC != nil {
		return meshInnerCubic
	}
	return l.quality.host.window
}

type meshHostRoutes struct {
	dev, src string
	owned    map[string]int
	run      func(...string) (string, error)
}

func (h *meshHostRoutes) sync(dst string, window int) error {
	old := h.owned[dst]
	if old == window {
		return nil
	}
	prefix := dst + "/32"
	existing, err := h.run("show", "exact", prefix)
	if err != nil {
		return err
	}
	existing = strings.TrimSpace(existing)
	if existing == "" {
		delete(h.owned, dst)
		old = 0
		if window == 0 {
			return nil
		}
	} else {
		line := " " + strings.Join(strings.Fields(existing), " ") + " "
		if old == 0 || strings.Contains(existing, "\n") {
			return nil
		}
		policy := "initcwnd " + strconv.Itoa(old)
		if old == meshInnerCubic {
			policy = "congctl cubic"
		}
		for _, field := range []string{"dev " + h.dev, "proto 242", "src " + h.src, "metric 4775", policy} {
			if !strings.Contains(line, " "+field+" ") {
				delete(h.owned, dst)
				return nil
			}
		}
	}
	op := "change"
	if window == 0 {
		op = "del"
	} else if old == 0 {
		path, err := h.run("get", dst)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(path+" ", dst+" dev "+h.dev+" src "+h.src+" ") {
			return nil
		}
		op = "add"
	}
	args := []string{op, prefix, "dev", h.dev, "src", h.src, "proto", "242", "metric", "4775"}
	if window == meshInnerCubic {
		args = append(args, "congctl", "cubic")
	} else if window != 0 {
		args = append(args, "initcwnd", strconv.Itoa(window))
		if window >= 192 {
			args = append(args, "congctl", "cubic", "rto_min", "1200ms")
		} else {
			args = append(args, "rto_min", "600ms")
		}
	}
	if _, err = h.run(args...); err != nil {
		return err
	}
	if window == 0 {
		delete(h.owned, dst)
	} else {
		h.owned[dst] = window
	}
	if window == meshInnerCubic {
		log.Printf("mesh tcp route %s dst=%s dev=%s inner_cc=cubic", op, dst, h.dev)
	} else {
		log.Printf("mesh tcp route %s dst=%s dev=%s initcwnd=%d", op, dst, h.dev, window)
	}
	return nil
}

func (m *meshNetwork) hostWindows(src netip.Addr, cubicPeer string) map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int)
	for id, l := range m.links {
		policy := l.hostPolicy(id, cubicPeer)
		if policy == 0 {
			continue
		}
		r, ok := m.route(id)
		if !ok || r.link != l || r.hops != 1 {
			continue
		}
		n, ok := m.s.cfg.Mesh.member(id)
		if ok && n.IP.Is4() && n.IP != src && n.Pool.Contains(n.IP) && m.s.cfg.Network.Contains(n.IP) {
			out[n.IP.String()] = policy
		}
	}
	return out
}

// Run iproute2 outside topology publication and packet processing. Never
// replace preexisting host routes, change the public path, or use sysctls.
func (m *meshNetwork) watchTCPRoutes(ctx context.Context, dev string) {
	if runtime.GOOS != "linux" {
		return
	}
	src := m.s.cfg.Mesh.local().IP
	if !src.Is4() {
		return
	}
	cubicPeer := strings.TrimSpace(os.Getenv("SGATE_MESH_QUIC_INNER_CUBIC_PEER"))
	h := meshHostRoutes{dev: dev, src: src.String(), owned: map[string]int{}}
	h.run = func(args ...string) (string, error) {
		t, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		b, err := exec.CommandContext(t, "ip", append([]string{"-4", "route"}, args...)...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%s: %w %s", args[0], err, strings.TrimSpace(string(b)))
		}
		return string(b), nil
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var nextLog time.Time
	for {
		select {
		case <-ctx.Done():
			return // owned TUN teardown removes all associated routes
		case <-tick.C:
		case <-m.hostWake:
		}
		wanted := m.hostWindows(src, cubicPeer)
		for dst := range h.owned {
			if wanted[dst] == 0 {
				wanted[dst] = 0
			}
		}
		for dst, w := range wanted {
			if ctx.Err() != nil {
				return
			}
			if err := h.sync(dst, w); err != nil && time.Now().After(nextLog) {
				log.Printf("mesh tcp route dst=%s: %v", dst, err)
				nextLog = time.Now().Add(time.Minute)
			}
		}
	}
}

// A route update after SYN cannot change that socket's initial cwnd.
// Use only authenticated long-haul samples. A sparse or clean standby
// must not undo a stronger signal from the other sockets.
func (m *meshNetwork) seedHostLocked(l *overlayLink, s meshSample) {
	if s.rtt < 100*time.Millisecond {
		return
	}
	h := &l.quality.host
	if s.sent >= 24 && s.lost >= 3 && s.lost*100 >= 8*s.sent {
		h.observe(int(s.rtt.Milliseconds()), 400, s.at)
		l.bulkImpaired.Store(true)
	} else if h.window == 0 {
		h.observe(int(s.rtt.Milliseconds()), -1, s.at)
	}
	select {
	case m.hostWake <- struct{}{}:
	default:
	}
}
