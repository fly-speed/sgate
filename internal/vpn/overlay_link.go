package vpn

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Listener.Close alone leaves accepted QUIC connections alive. Keep explicit
// ownership of both Transport and socket so VPN restart releases its port.
type overlayListener struct {
	*quic.Listener
	transport *quic.Transport
	socket    net.PacketConn
	once      sync.Once
}

func listenOverlay(addr string, tlsConfig *tls.Config, config *quic.Config) (*overlayListener, error) {
	socket, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, err
	}
	if config != nil && config.InlineSinglePackets {
		socket = meshFastSocket(socket)
	}
	transport := &quic.Transport{Conn: socket}
	listener, err := transport.Listen(tlsConfig, config)
	if err != nil {
		transport.Close()
		socket.Close()
		return nil, err
	}
	return &overlayListener{Listener: listener, transport: transport, socket: socket}, nil
}
func (l *overlayListener) Close() error {
	l.once.Do(func() { l.Listener.Close(); l.transport.Close(); l.socket.Close() })
	return nil
}

// overlayLink owns a bounded unreliable IP queue and one serialized control
// stream. The authenticated transport supplies encryption and replay protection.
type overlayLink struct {
	replica              *meshReplica
	sideProgress         atomic.Uint64
	preferDirect         bool
	bulkRecent           atomic.Int64
	bulkMove             atomic.Pointer[meshBulkMove]
	bulkBound            atomic.Bool
	bulkStandby          bool
	spareBound           atomic.Bool
	spare                atomic.Pointer[recordConnection]
	bulkUsingSpare       atomic.Bool
	bulkSwitched         atomic.Int64
	bulkCapable          bool
	bulk                 atomic.Pointer[recordConnection]
	interactiveCapable   bool
	interactive          atomic.Pointer[meshInteractive]
	inlineRelayID        string
	inlinePackets        [reliableBatchPackets][]byte
	inlineHost           meshHostWriter
	inlineSuffix         [][]byte       // receiveMu, committed prefix must not be retried
	transitCache         *meshHostBatch // sole reader or inline handoff under receiveMu
	endReason            atomic.Pointer[overlayEndReason]
	backlogAlarm         atomic.Bool
	retirementPending    atomic.Uint32
	backlogLoss          atomic.Uint64
	bulkExtra            int
	bulkReady            chan struct{}
	bulkWaiting          atomic.Bool
	bulkRetry            atomic.Int64
	queueOverflows       atomic.Uint64
	bulkQueuePeak        atomic.Uint64
	bulkWindows          meshTCPQueue
	bulkImpaired         atomic.Bool
	bulkClamps           atomic.Uint64
	bulkWriteDrops       atomic.Uint64
	preference           bool
	adaptive             bool
	selectionID          string
	dialEndpoint         string
	started              time.Time
	meshGrant            *MeshAccessGrant
	meshControl          bool
	trafficGeneration    uint64
	trafficTX, trafficRX atomic.Uint64
	smallRepair          bool
	smallBatch           bool
	pathBatch            bool
	wideBatch            bool
	schedule             *meshSmallSchedule
	history              *meshHistory
	repairStream         controlChannel
	sparseStream         controlChannel
	meshQUIC             *meshQUICMetrics
	meshTCP              *meshTCPStream
	tcpQueue             chan *overlayPacket
	packetPipe           *peerDataPipe
	ctx                  context.Context
	conn                 connection
	stream               controlChannel
	queue                chan *overlayPacket
	controls             chan peerMessage
	stats                *Stats
	allow                func([]byte) bool
	meshServer           *Server
	meshNext             string
	reroute              func([]byte, string, uint8) bool
	wire                 string
	heartbeat            time.Duration
	routing              bool
	multiHop             bool
	quality              meshQuality // guarded by meshNetwork.mu
	drainLimit           time.Time   // fixed on first detour observation, guarded by meshNetwork.mu
	routePaths           [][]string
	routeDetails         [][]meshHopState
	routesAt             time.Time
	namedRouting         bool
	topologyIDs          []string
	topology             uint64
	topologyAt           time.Time
	direct               bool
	probes               chan []byte
	onProbe              func([]byte)
}
type overlayPacket struct {
	copyID            uint64
	queuedAt          time.Time
	transit           bool
	ingress           string
	ingressGeneration uint64
	redirects         uint8
	urgent            bool
	next              *overlayPacket // owned by meshTCPQueue only, cleared before delivery
	n                 int
	data              [1500]byte
}

var overlayTrafficGeneration atomic.Uint64

var overlayPackets = sync.Pool{New: func() any { return new(overlayPacket) }}

func newOverlayLink(c *quic.Conn, s *quic.Stream, stats *Stats) *overlayLink {
	return newOverlayTransportLink(quicConnection{c}, s, stats)
}
func newOverlayTransportLink(c connection, s controlChannel, stats *Stats) *overlayLink {
	return &overlayLink{trafficGeneration: overlayTrafficGeneration.Add(1), ctx: c.Context(), conn: c, stream: s, queue: make(chan *overlayPacket, queueSize), controls: make(chan peerMessage, 64), probes: make(chan []byte, 8), stats: stats}
}
func (l *overlayLink) control(v peerMessage) error {
	select {
	case <-l.ctx.Done():
		return net.ErrClosed
	default:
	}
	select {
	case l.controls <- v:
		return nil
	default:
		return errors.New("mesh control queue full")
	}
}
func (l *overlayLink) send(p []byte) bool {
	return l.sendPacket(p, false)
}

// Apply the hop update directly in the queued copy. The receive buffer
// remains borrowed and can be reused as soon as this call returns.
func (l *overlayLink) sendPacket(p []byte, transit bool) bool {
	return l.forwardPacket(p, transit, nil)
}
func (l *overlayLink) forwardPacket(p []byte, transit bool, downstream *meshTCPStream) bool {
	return l.enqueueIP(p, transit, downstream, 0, "")
}
func (l *overlayLink) enqueueIP(p []byte, transit bool, downstream *meshTCPStream, redirects uint8, ingress string) bool {
	return l.enqueueClassified(p, transit, downstream, redirects, ingress, false, nil)
}

// Called only after meshSmallUDP and a host route lookup on the same packet.
// Keep TTL, admission, queue limits and writer-side route revalidation shared.
func (l *overlayLink) enqueueSmall(p []byte, transit bool, ingress string) bool {
	return l.enqueueClassified(p, transit, nil, 0, ingress, true, nil)
}

const meshSmallReserve = 8

func (l *overlayLink) enqueueClassified(p []byte, transit bool, downstream *meshTCPStream, redirects uint8, ingress string, small bool, incoming *overlayLink) bool {
	return l.enqueuePacket(p, transit, downstream, redirects, ingress, small, incoming, nil)
}

// Validated relay frames share a timestamp and a single notification.
// The final notification is independent of the last enqueue succeeding.
type meshRelayBurst struct {
	// Each burst belongs to one outgoing link. Reuse its cancellation
	// channel but still observe closure before admitting each packet.
	done           <-chan struct{}
	at             time.Time
	queued, urgent bool
}

func (l *overlayLink) notifyQueue(urgent, transit, batch bool) {
	if batch && l.meshServer != nil && l.smallBatch && l.meshQUIC != nil {
		l.hintMeshRead(urgent, transit, time.Now())
	}
	l.wakeQueue(urgent, transit, batch)
}

func (l *overlayLink) hintMeshRead(urgent, transit bool, now time.Time) {
	if dev, ok := l.meshServer.dev.(interface{ meshBatchHint(time.Time, bool) }); ok {
		// A relay needs room for both local and forwarded traffic.
		// A priority wake should flush now, without penalizing normal
		// local reads on all other paths for a full second.
		m := l.meshQUIC
		switch {
		case len(l.queue) >= meshBacklogThreshold || !m.denseReady(now) || m.consecutivePTO.Load() != 0 || m.burstDeadline.Load() > int64(now.Sub(meshEpoch)):
			dev.meshBatchHint(now, false)
		case transit:
			if !urgent && len(l.queue) <= 12 && repairRoom(m) && m.acked.Load() > 0 {
				if relay, ok := dev.(interface{ meshRelayHint(time.Time) }); ok {
					relay.meshRelayHint(now)
					return
				}
			}
			dev.meshBatchHint(now, false)
		case !urgent && len(l.queue) <= 12:
			dev.meshBatchHint(now, true)
		}
	}
}

func (l *overlayLink) wakeQueue(urgent, transit, batch bool) {
	if len(l.queue) >= meshBacklogThreshold {
		l.noteMeshBacklog()
	}
	if l.schedule != nil && !l.schedule.gate.notify(l, urgent, transit) && (urgent || len(l.queue) == 10 || batch && len(l.queue) > 10) {
		select {
		case l.schedule.wake <- struct{}{}:
		default:
		}
	}
}

func (l *overlayLink) enqueuePacket(p []byte, transit bool, downstream *meshTCPStream, redirects uint8, ingress string, small bool, incoming *overlayLink, burst *meshRelayBurst) bool {
	if len(p) > 1500 {
		return false
	}
	var done <-chan struct{}
	if burst != nil && burst.done != nil {
		done = burst.done
	} else {
		done = l.ctx.Done()
		if burst != nil {
			burst.done = done
		}
	}
	select {
	case <-done:
		return false
	default:
	}
	packet := overlayPackets.Get().(*overlayPacket)
	packet.ingress = ingress
	packet.ingressGeneration = 0
	if incoming != nil && incoming.meshNext == ingress && transit {
		packet.ingressGeneration = incoming.trafficGeneration
	}
	packet.transit = transit || ingress != ""
	packet.redirects = redirects
	packet.n = len(p)
	if transit {
		if !meshTransitPacket(packet.data[:packet.n], p) {
			overlayPackets.Put(packet)
			return false
		}
	} else {
		copy(packet.data[:], p)
	}
	if downstream != nil {
		downstream.selectLane(packet.data[:packet.n], true).queue.limitWindow(packet.data[:packet.n])
	}
	if !small && l.meshTCP != nil && len(p) >= 20 && p[0]>>4 == 4 && p[9] == 6 && !tcpACKOnly(p) {
		// An outbound SYN may have a SYN-ACK arriving on the
		// dedicated socket while unrelated downloads are being batched.
		if !transit && l.meshQUIC != nil && len(p) <= 512 {
			h := int(p[0]&15) * 4
			if h >= 20 && len(p) >= h+20 && p[h+13]&0x12 == 0x02 {
				l.meshQUIC.localSYN.Store(true)
			}
		}
		l.meshTCP.enqueue(l, packet)
		return true
	}
	if !transit && l.bulkCapable && len(p) >= 40 && p[0] == 0x45 && p[9] == 6 && p[33]&0x3f == 0x12 {
		q := &l.bulkWindows
		q.mu.Lock()
		q.confirmWindow(p, meshTCPKey(p))
		q.mu.Unlock()
	}
	side := l.interactive.Load()
	if side == nil && l.replica != nil {
		side = l.replica.backup.Load()
	}
	if side != nil && side.offer(packet) {
		return true
	}
	outgoing := l.queue
	if !small && l.tcpQueue != nil && len(p) > 9 && p[9] == 6 && !tcpACKOnly(p) {
		outgoing = l.tcpQueue
		// The TCP data queue propagates backpressure instead of discarding
		// an admitted packet. Tail drops here collapse the inner congestion
		// window even on a healthy LAN. The writer's deadline closes the link
		// on a black hole; cancellation then returns this unsent packet to the
		// caller for primary-path fallback. UDP keeps nonblocking admission.
		select {
		case outgoing <- packet:
			if l.direct {
				storeMax(&l.stats.directQueuePeak, uint64(len(outgoing)))
			}
			return true
		case <-l.ctx.Done():
			overlayPackets.Put(packet)
			return false
		}
	}
	// Transit timing reflects the previous hop's aggregation, not
	// local application response time. Keep explicit priority markings.
	packet.queuedAt = time.Time{}
	var seed time.Time
	localHost := small && burst == nil && !transit && ingress == "" && redirects == 0
	urgent := redirects != 0
	if l.schedule != nil && !urgent {
		small = small || meshSmallUDP(p)
		if transit {
			urgent = !small || p[1]>>2 == 46 || p[1]>>2 == 40
			if burst != nil {
				packet.queuedAt = burst.at
			} else if !urgent && len(outgoing) >= 8 {
				packet.queuedAt = time.Now()
			}
		} else {
			var now time.Time
			if burst != nil {
				now = burst.at
			} else {
				now = time.Now()
			}
			if localHost {
				seed = now
			}
			urgent = !small || l.schedule.urgentSmall(p, now)
			if small {
				packet.queuedAt = now
			}
		}
	}
	packet.urgent = urgent
	// Only local TCP data can use the WAN burst allowance. Leave space in the same FIFO
	// for small replies and ACKs even during a burst of TUN segments.
	admission := outgoing
	if l.wire == "tcp" && l.meshServer != nil && len(p) > 256 && len(outgoing) >= queueSize {
		storeMax(&l.bulkQueuePeak, uint64(len(outgoing)))
		if packet.transit || redirects != 0 || p[9] != 6 || !l.waitBulkSpace(done) {
			admission = nil
		}
	}
	select {
	case admission <- packet:
		if burst != nil {
			burst.queued = true
			burst.urgent = burst.urgent || urgent
		} else {
			// TUN cannot return a batch of ordinary UDP packets before
			// timed reads are active. A validated singleton must also
			// supply local feedback to bootstrap moderate-rate reads.
			if !seed.IsZero() && l.meshServer != nil && l.smallBatch && l.meshQUIC != nil {
				l.hintMeshRead(urgent, false, seed)
			}
			l.wakeQueue(urgent, transit || ingress != "", false)
		}
		if l.direct {
			storeMax(&l.stats.directQueuePeak, uint64(len(outgoing)))
		}
	default:
		if l.meshServer != nil && outgoing == l.queue {
			l.queueOverflows.Add(1)
			if packet.transit {
				l.stats.meshTransitFull.Add(1)
			} else {
				l.stats.meshLocalFull.Add(1)
			}
			l.noteMeshBacklog()
		}
		overlayPackets.Put(packet)
		l.stats.drops.Add(1)
		if l.direct {
			l.stats.directQueueDrops.Add(1)
		}
	}
	return true
}
func (l *overlayLink) run(ctx context.Context, mtu int, receive func([]byte), control func(peerMessage) error, receiveBatch ...func([][]byte)) {
	stop := context.AfterFunc(ctx, func() { l.noteEnd("context", ctx.Err()); l.conn.CloseWithError(0, "overlay stopped") })
	defer stop()
	var receiveMu sync.Mutex
	var gapTimer meshGapTimer
	defer gapTimer.stop(&receiveMu)
	var wg sync.WaitGroup
	wg.Add(3)
	for _, lane := range l.meshTCP.streams() {
		defer lane.drain()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer l.conn.CloseWithError(0, "mesh TCP sender stopped")
			if err := lane.send(l, mtu); err != nil {
				l.noteEnd("tcp_stream_send", err)
			}
		}()
	}
	if l.tcpQueue != nil {
		wg.Add(1)
		go func() { defer wg.Done(); l.sendTCPPackets() }()
	}
	// A callback can enqueue a reply while the remote node is also sending a
	// request. Keep the reader independent of stream write backpressure.
	go func() {
		defer wg.Done()
		defer l.conn.CloseWithError(0, "overlay control writer stopped")
		var tick <-chan time.Time
		if l.heartbeat > 0 {
			timer := time.NewTicker(l.heartbeat)
			defer timer.Stop()
			tick = timer.C
		}
		for {
			var m peerMessage
			select {
			case <-l.conn.Context().Done():
				return
			case now := <-tick:
				if l.multiHop && l.meshServer != nil && l.meshServer.mesh != nil {
					l.meshServer.mesh.checkStall(l, now)
				}
				m = peerMessage{Kind: "mesh-keepalive"}
			case m = <-l.controls:
			}
			// Congestion and retransmission can temporarily block the control
			// stream too. Do not kill a heartbeat-capable link sooner on writes
			// than its receive-silence budget permits.
			writeBudget := 2 * time.Second
			if l.heartbeat > 0 {
				writeBudget = 6 * l.heartbeat
			}
			l.stream.SetWriteDeadline(time.Now().Add(writeBudget))
			limit := 4096
			if l.meshControl {
				limit = 64 << 10
				if l.multiHop {
					limit = 256 << 10
				}
			}
			err := writeJSONLimit(l.stream, m, limit)
			l.stream.SetWriteDeadline(time.Time{})
			if err != nil {
				l.noteEnd("control_write", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer l.conn.CloseWithError(0, "overlay sender stopped")
		var id uint64
		small := meshSmallSender{clock: time.Now}
		var batch meshHostBatch
		var idle meshIdleRepair
		defer idle.stop()
		sparse := meshSparseWriter{stream: l.sparseStream}
		var repair meshRepairSender
		defer repair.stop()
		singleP := runtime.GOMAXPROCS(0) == 1
		var ackTimer *time.Timer
		var ackWindow meshACKWindow
		if l.meshTCP != nil {
			ackTimer = time.NewTimer(time.Hour)
			ackTimer.Stop()
			defer ackTimer.Stop()
		}
		workspace := make([]byte, headerSize+fragmentPayload)
		reliable, _ := l.conn.(*recordConnection)
		udp, _ := l.conn.(*udpConnection)
		var frames [2 * reliableBatchPackets][headerSize + fragmentPayload]byte
		var frameStorage [2 * reliableBatchPackets][]byte
		var owned [reliableBatchPackets]*overlayPacket
		var packets [reliableBatchPackets][]byte
		limit := len(owned)
		if reliable != nil {
			limit = min(limit, reliable.batchBytes()/(1500+3))
		}
		if l.packetPipe != nil {
			limit = min(limit, l.packetPipe.batchBytes()/(1500+3))
		}
		var carry meshCarry
		defer carry.discard()
		writerDone := l.conn.Context().Done()
		var deferredHint bool
		var gateTick <-chan time.Time
		if l.smallBatch {
			defer l.schedule.gate.release()
		}
		for {
			var first *overlayPacket
			var started time.Time
			var carried int
			q := l.queue
			var ready <-chan struct{}
			fired, early := false, false
			if gateTick != nil {
				ready = l.schedule.gate.ready
				q = nil
			}
			select {
			case <-writerDone:
				return
			case gap := <-idle.next(l.history):
				now := time.Now()
				l.history.pending = gap
				l.history.noteRequest(gap)
				l.history.expires = now.Add(time.Second)
				l.history.retry(l, now)
			case <-idle.creditSignal():
				// Stale hints from a preceding turn are harmless. wake rechecks
				// the current window, pacing, eligibility and authorization.
				if idle.takeCredit() {
					l.meshQUIC.gapCreditWake.Add(1)
					idle.stop()
					idle.wake(l, small.seq, time.Now())
				}
			case <-idle.tick:
				idle.wake(l, small.seq, time.Now())
			case <-repair.tick:
				repair.tick = nil
				if len(l.queue) == 0 && time.Since(repair.last) < 60*time.Millisecond && repairRoom(l.meshQUIC) {
					if l.conn.SendDatagram(repair.frame[:repair.n]) == nil {
						l.meshQUIC.repairSent.Add(1)
					}
				}
			case b := <-l.probes:
				if l.retirementPending.Load() != 0 {
					deferredHint = l.consumeRetirement(small.seq)
				}
				if b == nil {
					continue
				}
				if l.history.sendConfirm(b) {
					continue
				}
				if l.packetPipe != nil {
					if l.control(peerMessage{Kind: "path-probe", ProbeSequence: binary.BigEndian.Uint64(b[2:]), ProbeReply: b[1] == 1}) != nil {
						return
					}
				} else if l.conn.SendDatagram(b) != nil {
					return
				}
			case first = <-q:
				if carry.n > 0 {
					// An untimed suffix only exists when this sole consumer
					// left more packets queued. Prepend before validation.
					carried = carry.take(owned[:])
					owned[carried] = first
					carried++
					first = owned[0]
					started = time.Now()
				}
			case <-gateTick:
				fired = true
			case <-ready:
				fired, early = true, true
			}
			if fired {
				started = l.schedule.gate.releaseAfter(early)
				gateTick = nil
				if carry.n > 0 {
					carried = carry.take(owned[:])
					first = owned[0]
				} else {
					select {
					case first = <-l.queue:
					default:
					}
				}
			}
			if first != nil {
				owned[0] = first
				var delay time.Duration
				// Transit ACKs were already batched at the source. Drain the
				// available queue without adding another timer at every relay.
				if !first.transit && l.meshTCP != nil && l.meshQUIC != nil {
					if meshACKBatchable(first.data[:first.n]) {
						l.meshQUIC.ackBatches.Add(1)
						rtt := l.meshQUIC.rtt.Load()
						if rtt >= 20000 {
							delay = ackWindow.flowDelay(time.Now(), time.Duration(rtt)*time.Microsecond, l.meshTCP.rx.Load(), first.data[:first.n])
							if delay > 0 && len(l.queue) == 0 && singleP {
								runtime.Gosched()
							}
							if len(l.queue) > 0 && delay <= 4*time.Millisecond {
								delay = 0
							}
							if delay > 0 {
								l.meshQUIC.ackTimers.Add(1)
							}
						}
					}
				}
				var n int
				firstSmall := (l.smallBatch || l.meshServer != nil) && meshSmallUDP(first.data[:first.n])
				if l.smallBatch && firstSmall {
					if started.IsZero() {
						n = small.collect(ctx, l, owned[:limit], ackTimer)
					} else {
						small.observe(started)
						prefix := max(0, carried-1)
						n = prefix + collectMeshACKBatch(ctx, l.queue, owned[prefix:limit], 0, nil)
					}
				} else {
					n = collectMeshACKBatch(ctx, l.queue, owned[:limit], delay, ackTimer)
				}
				if l.bulkReady != nil && l.bulkWaiting.Load() && len(l.queue) < l.bulkLimit() {
					select {
					case l.bulkReady <- struct{}{}:
					default:
					}
				}
				accepted := packets[:0]
				routes, addresses := batch.routes, batch.addresses
				if l.meshServer != nil && (n > 1 || firstSmall) {
					batch.refresh(l.meshServer)
				}
				hasTCP := false
				var ingress [reliableBatchPackets]meshIngress
				allSmall := l.smallBatch && l.meshServer != nil
				// Protect the first batch validated against a new routing snapshot.
				small.priority = routes != batch.routes || addresses != batch.addresses
				if firstSmall && l.smallBatch && n == reliableBatchPackets && len(l.queue) >= reliableBatchPackets {
					n = carry.pack(owned[:n], l.smallFrameLimit())
				} else if n > 8 && l.smallBatch && singleP && !small.priority && small.streak >= 3 && l.history != nil && ackTimer != nil {
					gateTick = carry.hold(l, owned[:n], ackTimer, time.Now())
					n -= carry.n
				}
				for _, item := range owned[:n] {
					if item.urgent || item.redirects != 0 {
						small.priority = true
						if item.urgent && !item.queuedAt.IsZero() && l.meshQUIC != nil {
							wait := time.Since(item.queuedAt)
							l.meshQUIC.priorityCount.Add(1)
							l.meshQUIC.priorityUS.Add(uint64(wait.Microseconds()))
							if wait >= 2*time.Millisecond {
								l.meshQUIC.prioritySlow.Add(1)
							}
						}
					}
					p := item.data[:item.n]
					// Bind the decision to this writer, route snapshot and node IP pair.
					// Client traffic always repeats account and policy checks.
					ok := true
					isSmall := l.meshServer != nil && len(p) <= mtu && meshSmallUDP(p)
					if isSmall {
						if _, hit := batch.lookup(l.meshServer, meshHostPair(p)); !hit {
							ok = l.meshServer.meshOutboundAllowed(p, l.meshNext, &batch)
						}
					} else if l.allow != nil {
						ok = l.allow(p)
					}
					if !ok {
						if (!item.transit || item.ingress != "") && l.reroute != nil && meshSmallUDP(p) && l.reroute(p, item.ingress, item.redirects) {
							continue
						}
						if l.meshServer != nil {
							l.stats.meshEgressDenied.Add(1)
						}
						l.stats.drops.Add(1)
						continue
					}
					allSmall = allSmall && isSmall
					if allSmall && item.transit {
						ingress[len(accepted)] = meshIngress{generation: item.ingressGeneration, transit: true}
					}
					if !isSmall && reliable == nil && (l.packetPipe == nil || len(p) < 20 || p[9] != 6) {
						clampTCPMSS(p, mtu)
					}
					hasTCP = hasTCP || len(p) > 9 && p[9] == 6
					accepted = append(accepted, p)
				}
				if hasTCP && l.meshTCP != nil {
					before := len(accepted)
					accepted = coalesceMeshACKs(accepted)
					l.meshTCP.acksCoalesced.Add(uint64(before - len(accepted)))
				}
				var err error
				if reliable != nil {
					if data := l.bulkWriter(accepted); data != nil {
						// Never replay an ambiguous partial write. Inner TCP recovers
						// missing segments. The route and its control stream stay alive.
						l.bulkRecent.Store(time.Now().UnixNano())
						data.raw.SetWriteDeadline(time.Now().Add(l.laneWriteTimeout(data)))
						if e := data.sendIPs(accepted); e != nil {
							l.bulkWriteDrops.Add(uint64(len(accepted)))
							l.removeBulk(data)
							data.finish(e)
							l.stats.drops.Add(uint64(len(accepted)))
						}
						data.raw.SetWriteDeadline(time.Time{})
					} else {
						err = reliable.sendIPs(accepted)
					}
				} else if l.packetPipe != nil && l.packetPipe.udp != nil {
					// ACKs must not wait behind a reliable outer TCP stream or
					// its loss recovery. UDP/ICMP also retain datagram semantics.
					err = l.packetPipe.sendUDPIPs(accepted)
				} else {
					batch := frameStorage[:0]
					send := l.conn.SendDatagram
					if udp != nil {
						send = func(frame []byte) error {
							i := len(batch)
							n := copy(frames[i][:], frame)
							batch = append(batch, frames[i][:n])
							return nil
						}
					}

					// Only bind metadata to accepted packets. Mixed protocols
					// have no proof after ACK coalescing changes the indices.
					var sources []meshIngress
					if allSmall {
						sources = ingress[:len(accepted)]
					}
					beforeSmall := small.seq
					for remaining := accepted; len(remaining) > 0; {
						p := remaining[0]
						if l.smallBatch && (allSmall || meshSmallUDP(p)) && (small.streak >= 3 || l.history != nil && small.protectSingleton() || len(remaining) > 1 && (allSmall || meshSmallUDP(remaining[1]))) {
							var used int
							used, err = small.sendBatch(l, remaining, time.Now(), allSmall, sources)
							if err == nil && sources != nil {
								sources = sources[used:]
							}
							if carried > 0 && len(remaining) == len(accepted) && len(accepted) == n && err == nil && used > carried {
								l.meshQUIC.merged.Add(1)
							}
							if err != nil {
								break
							}
							remaining = remaining[used:]
							continue
						}
						remaining = remaining[1:]
						id++
						wireID := id
						if l.smallRepair && len(l.queue) == 0 && len(p) >= 20 && p[9] != 6 {
							now := time.Now()
							if sparse.stream != nil && (l.history == nil || !l.history.busy()) && repairRoom(l.meshQUIC) && l.meshQUIC.consecutivePTO.Load() == 0 {
								if sent, e := sparse.send(p, &repair, now, send); sent {
									if e != nil {
										err = e
										break
									}
									continue
								}
							}
							wireID = repair.protect(p, id, l.meshQUIC, now)
						}
						if err = fragmentsBuffer(p, wireID, send, workspace); err != nil {
							break
						}
						if wireID != id {
							repair.remember(workspace[:headerSize+len(p)])
						}
					}
					// The writer cannot process a tail timeout mid-drain.
					// Arm once for the final frame, even if this relay batch
					// spanned several QUIC datagrams.
					if err == nil && l.history != nil && small.seq != beforeSmall {
						idle.sent(&small)
					}
					if err == nil && udp != nil {
						for len(batch) > 0 {
							n := min(len(batch), reliableBatchPackets)
							if err = udp.SendDatagrams(batch[:n]); err != nil {
								break
							}
							batch = batch[n:]
						}
					}
					if udp != nil {
						clear(frameStorage[:])
					}

				}
				if err == nil {
					var meshBytes uint64
					for _, p := range accepted {
						if l.direct {
							l.stats.directTX.Add(uint64(len(p)))
						} else if !isPathProbeIP(p) {
							if l.meshControl {
								meshBytes += uint64(len(p))
							} else {
								l.stats.overlayTX.Add(uint64(len(p)))
							}
						}
					}
					if meshBytes > 0 {
						l.stats.overlayTX.Add(meshBytes)
						l.trafficTX.Add(meshBytes)
					}
				}
				if carry.n == 0 && gateTick == nil && l.smallBatch && singleP && small.streak >= 3 && firstSmall && ackTimer != nil {
					now := time.Now()
					// A series of single, already aggregated incoming frames
					// rarely benefits from another full relay interval. The
					// shared timestamp is set once per validated relay burst.
					small.relayRun = relayRun(small.relayRun, owned[:n], allSmall && !small.priority && n == small.count)
					dense := small.count >= 2 && (l.history == nil || !l.history.busy()) && now.Sub(small.saved) < 8*time.Millisecond && l.meshQUIC.denseReady(now)
					gateTick = l.schedule.gate.park(l.queue, ackTimer, &small, dense, l.smallFrameLimit())

				}
				for _, item := range owned[:n] {
					overlayPackets.Put(item)
				}
				clear(owned[:n])
				clear(packets[:n])
				if err != nil {
					l.noteEnd("packet_send", err)
					return
				}
				if deferredHint {
					deferredHint = false
					if carry.n == 0 {
						l.finishSwitchHint(small.seq)
					}
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer l.conn.CloseWithError(0, "overlay receiver stopped")
		var smallRX meshSmallWindow
		var repairs meshRepairWindow
		r := reassembler{stats: l.stats}
		reliable, _ := l.conn.(*recordConnection)
		batchReceiver, _ := l.conn.(interface {
			receiveDatagrams(context.Context, [][]byte) ([][]byte, error)
		})
		var dataStorage, packetStorage, overflow [reliableBatchPackets][]byte
		deliver := func(packets [][]byte, meshBytes uint64) {
			if meshBytes > 0 {
				l.trafficRX.Add(meshBytes)
			}
			if len(packets) > 0 {
				if len(receiveBatch) > 0 {
					receiveBatch[0](packets)
				} else {
					for _, p := range packets {
						receive(p)
					}
				}
			}
		}
		consume := func(data [][]byte) {
			receiveMu.Lock()
			defer receiveMu.Unlock()
			if len(l.inlineSuffix) > 0 {
				// Revalidate the unwritten suffix before later payloads.
				deliver(l.inlineSuffix, 0)
				clear(l.inlineSuffix)
				l.inlineSuffix = nil
			}
			packets := packetStorage[:0]
			var meshBytes uint64
			usedOverflow := false
			now := time.Now()
			for _, b := range data {
				if l.history != nil && len(b) > 0 && b[0] == meshGapType {
					l.history.request(b)
					continue
				}
				if l.smallBatch && len(b) > 0 && b[0] == meshSmallType {
					// Consecutive frames already returned by the same QUIC read
					// can share a route lookup batch and TUN descriptor acquisition.
					// Decode independently so an invalid frame cannot consume a
					// sequence or corrupt the preceding borrowed slices.
					scratch := packetStorage[:0]
					merge := len(packets) > 0
					if merge {
						scratch = overflow[:0]
						usedOverflow = true
					}
					if !l.pathBatch && len(b) > meshSmallWide {
						l.stats.drops.Add(1)
						continue
					}
					group, ok := smallRX.decode(b, mtu, scratch, l.meshQUIC)
					if !ok {
						l.stats.drops.Add(1)
						continue
					}
					if l.history != nil {
						smallRX.feedbackAt(l, now)
					}
					var size uint64
					for _, ip := range group {
						l.schedule.received(ip, now)
						size += uint64(len(ip))
					}
					l.stats.overlayRX.Add(size)
					if len(packets)+len(group) > reliableBatchPackets {
						deliver(packets, meshBytes)
						packets, meshBytes = packetStorage[:0], 0
					}
					if !merge {
						packets = group
					} else {
						packets = append(packets, group...)
					}
					meshBytes += size
					continue
				}
				if len(packets) == reliableBatchPackets {
					deliver(packets, meshBytes)
					packets, meshBytes = packetStorage[:0], 0
				}
				if len(b) == 10 && b[0] == 3 && l.onProbe != nil {
					l.onProbe(b)
					continue
				}
				var p []byte
				var err error
				if (reliable != nil || l.packetPipe != nil || l.meshTCP != nil) && len(b) >= 2 && b[0] == 2 && b[1] == 0 {
					p = b[2:]
				} else {
					p, err = r.pushBorrowed(b, mtu, now)
				}
				if err != nil {
					l.stats.drops.Add(1)
					continue
				}
				if p != nil {
					if l.schedule != nil && meshSmallUDP(p) {
						l.schedule.received(p, now)
					}
					if l.smallRepair && repairs.duplicate(b, l.meshQUIC) {
						continue
					}
					if !l.direct && !isPathProbeIP(p) {
						l.stats.overlayRX.Add(uint64(len(p)))
						if l.meshControl {
							meshBytes += uint64(len(p))
						}
					}
					packets = append(packets, p)
				}
			}
			// A later datagram in this same read may already have healed
			// the gap. Make one timer decision per receive batch.
			if l.history != nil && (gapTimer.timer != nil || smallRX.count != 0 || smallRX.finalCount != 0 || smallRX.singleWitness()) {
				gapTimer.start(&receiveMu, &smallRX, l)
			}
			deliver(packets, meshBytes)
			clear(packetStorage[:])
			if usedOverflow {
				clear(overflow[:])
			}
		}
		if qc, ok := l.conn.(quicConnection); ok && l.transitCache != nil && l.smallBatch && l.schedule != nil && l.meshQUIC != nil && l.history != nil {
			qc.SetDatagramHandoff(func(b []byte) bool {
				if len(b) < meshSmallHeader+28 || b[0] != meshSmallType || b[1] != 0 || !receiveMu.TryLock() {
					return false
				}
				defer receiveMu.Unlock()
				if ctx.Err() != nil || len(l.inlineSuffix) > 0 || gapTimer.timer != nil || gapTimer.closed {
					return false
				}
				return l.tryTransit(b, mtu, &smallRX)
			})
			defer qc.SetDatagramHandoff(nil)
		}
		if l.sparseStream != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer l.sparseStream.CancelRead(0)
				readMeshSparse(l.sparseStream, consume)
			}()
		}
		if l.repairStream != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer l.repairStream.CancelRead(0)
				var mark func(uint64)
				if l.history != nil && l.history.witness {
					mark = func(seq uint64) {
						receiveMu.Lock()
						defer receiveMu.Unlock()
						if !gapTimer.closed && gapTimer.observeTail(&smallRX, l, seq, time.Now()) {
							gapTimer.start(&receiveMu, &smallRX, l)
						}
					}
				}
				readMeshRecords(l.repairStream, consume, mark, l.history != nil && l.history.confirm)
			}()
		}
		for _, lane := range l.meshTCP.streams() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer l.conn.CloseWithError(0, "mesh TCP receiver stopped")
				if err := lane.receive(consume); err != nil {
					l.noteEnd("tcp_stream_receive", err)
				}
			}()
		}
		if l.packetPipe != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer l.conn.CloseWithError(0, "peer TCP stream stopped")
				if l.packetPipe.setPacketHandler(ctx, func(data [][]byte) error { consume(data); return ctx.Err() }) != nil {
					return
				}
				select {
				case <-ctx.Done():
				case <-l.conn.Context().Done():
				case <-l.packetPipe.Context().Done():
				}
			}()
		}
		// Reliable decoders can deliver borrowed packets directly, with no extra
		// per-packet allocation or channel hop. Delivery completes before reuse.
		var directReceiver interface {
			setPacketHandler(context.Context, func([][]byte) error) error
		}
		if reliable != nil && reliable.packetHandler != nil {
			directReceiver = reliable
		}
		if udp, ok := l.conn.(*udpConnection); ok && udp.packetHandler != nil {
			directReceiver = udp
		}
		if directReceiver != nil {
			if directReceiver.setPacketHandler(ctx, func(data [][]byte) error { consume(data); return ctx.Err() }) != nil {
				return
			}
			select {
			case <-ctx.Done():
			case <-l.conn.Context().Done():
			}
			return
		}
		for {
			var data [][]byte
			var err error
			if batchReceiver != nil {
				data, err = batchReceiver.receiveDatagrams(ctx, dataStorage[:0])
			} else {
				var b []byte
				b, err = l.conn.ReceiveDatagram(ctx)
				if err == nil {
					data = append(dataStorage[:0], b)
				}
			}
			if err != nil {
				l.noteEnd("packet_receive", err)
				return
			}
			consume(data)
			clear(dataStorage[:])
		}
	}()
	var controlReader io.Reader = l.stream
	var grace *meshControlGrace
	if l.bulkCapable && l.heartbeat == time.Second {
		grace = &meshControlGrace{controlChannel: l.stream, link: l}
		controlReader = grace
	}
	var fast *meshControlRead
	if l.multiHop && l.heartbeat == time.Second && l.meshQUIC != nil {
		fast = &meshControlRead{stream: l.stream, metrics: l.meshQUIC}
		controlReader = fast
	}
	for {
		var m peerMessage
		if l.heartbeat > 0 {
			deadline := time.Now().Add(6 * l.heartbeat)
			if grace != nil {
				grace.begin(deadline)
			}
			if fast != nil {
				fast.deadline = deadline
			}
			l.stream.SetReadDeadline(deadline)
		}
		limit := uint32(4096)
		if l.meshControl {
			limit = 64 << 10
			if l.multiHop {
				limit = 256 << 10
			}
		}
		if err := readJSONLimit(controlReader, &m, limit); err != nil {
			l.noteEnd("control_read", err)
			break
		}
		if err := control(m); err != nil {
			l.noteEnd("control_handler", err)
			break
		}
	}
	l.conn.CloseWithError(0, "overlay control ended")
	wg.Wait()
	for {
		select {
		case p := <-l.queue:
			overlayPackets.Put(p)
		case p := <-l.tcpQueue:
			overlayPackets.Put(p)
		default:
			return
		}
	}
}

// Batch producer notifications, never packet admission. Check each route
// independently and return the unconsumed suffix to the ordinary dispatcher.
func (b *meshHostBatch) enqueueLocalPrefix(s *Server, packets [][]byte) [][]byte {
	var links [4]*overlayLink
	var bursts [4]meshRelayBurst
	used := 0
	now := time.Now()
	for len(packets) > 0 {
		p := packets[0]
		l := b.tunHost(s, p)
		if l == nil {
			break
		}
		i := 0
		for i < used && links[i] != l {
			i++
		}
		if i == used {
			if used == len(links) {
				break
			}
			links[i] = l
			bursts[i].at = now
			used++
		}
		if !l.enqueuePacket(p, false, nil, 0, "", true, nil, &bursts[i]) {
			break
		}
		packets = packets[1:]
		if bursts[i].urgent {
			break
		}
	}
	for i := 0; i < used; i++ {
		if bursts[i].queued {
			links[i].notifyQueue(bursts[i].urgent, false, true)
		}
	}
	return packets
}

// Give the writer one short chance to drain a local TCP burst without
// consuming ACK slots. Never block transit or repeatedly wait on a stall.
// Keep GSO headroom across recovery. Shrinking admission on loss would
// discard the very segments needed to close the inner TCP gap.
const meshWANBurst = 24 * queueSize

func (l *overlayLink) bulkLimit() int {
	limit := queueSize + l.bulkExtra
	if limit > 6*queueSize {
		r := l.activeBulk()
		if r == nil {
			return 6 * queueSize
		}
		if limit > meshWANBurst && !r.bulkFast.Load() {
			return meshWANBurst
		}
	}
	return limit
}

func (l *overlayLink) waitBulkSpace(done <-chan struct{}) bool {
	if len(l.queue) < l.bulkLimit() {
		return true
	}
	if l.bulkReady == nil || time.Now().UnixNano() < l.bulkRetry.Load() || !l.bulkWaiting.CompareAndSwap(false, true) {
		return false
	}
	defer l.bulkWaiting.Store(false)
	timer := time.NewTimer(2 * time.Millisecond)
	defer timer.Stop()
	for len(l.queue) >= l.bulkLimit() {
		select {
		case <-l.bulkReady:
		case <-done:
			return false
		case <-timer.C:
			l.bulkRetry.Store(time.Now().Add(5 * time.Millisecond).UnixNano())
			return false
		}
	}
	return true
}
