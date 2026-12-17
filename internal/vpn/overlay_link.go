package vpn

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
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
	endReason            atomic.Pointer[overlayEndReason]
	preference           bool
	selectionID          string
	dialEndpoint         string
	started              time.Time
	meshGrant            *MeshAccessGrant
	meshControl          bool
	trafficGeneration    uint64
	trafficTX, trafficRX atomic.Uint64
	smallRepair          bool
	smallBatch           bool
	wideBatch            bool
	schedule             *meshSmallSchedule
	history              *meshHistory
	repairStream         controlChannel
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
	queuedAt  time.Time
	transit   bool
	ingress   string
	redirects uint8
	urgent    bool
	next      *overlayPacket // owned by meshTCPQueue only, cleared before delivery
	data      [1500]byte
	n         int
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
	if len(p) > 1500 {
		return false
	}
	select {
	case <-l.ctx.Done():
		return false
	default:
	}
	packet := overlayPackets.Get().(*overlayPacket)
	packet.ingress = ingress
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
	if l.meshTCP != nil && len(p) >= 20 && p[0]>>4 == 4 && p[9] == 6 && !tcpACKOnly(p) {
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
	outgoing := l.queue
	if l.tcpQueue != nil && len(p) > 9 && p[9] == 6 && !tcpACKOnly(p) {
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
	urgent := redirects != 0
	if l.schedule != nil && !urgent {
		if transit {
			urgent = !meshSmallUDP(p) || p[1]>>2 == 46 || p[1]>>2 == 40
			if !urgent && len(outgoing) >= 8 {
				packet.queuedAt = time.Now()
			}
		} else {
			now := time.Now()
			urgent = l.schedule.urgent(p, now)
			if !urgent || meshSmallUDP(p) {
				packet.queuedAt = now
			}
		}
	}
	packet.urgent = urgent
	select {
	case outgoing <- packet:
		if l.schedule != nil && !l.schedule.gate.notify(l, urgent, transit || ingress != "") && (len(outgoing) == 10 || urgent) {
			select {
			case l.schedule.wake <- struct{}{}:
			default:
			}
		}
		if l.direct {
			storeMax(&l.stats.directQueuePeak, uint64(len(outgoing)))
		}
	default:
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
		var small meshSmallSender
		var batch meshHostBatch
		var idle meshIdleRepair
		defer idle.stop()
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
		var gateTick <-chan time.Time
		if l.smallBatch {
			defer l.schedule.gate.release()
		}
		for {
			var first *overlayPacket
			var started time.Time
			var carried int
			q := l.queue
			if gateTick != nil {
				q = nil
			}
			select {
			case <-l.conn.Context().Done():
				return
			case gap := <-idle.next(l.history):
				now := time.Now()
				l.history.pending = gap
				l.history.expires = now.Add(time.Second)
				l.history.retry(l, now)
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
				if l.packetPipe != nil {
					if l.control(peerMessage{Kind: "path-probe", ProbeSequence: binary.BigEndian.Uint64(b[2:]), ProbeReply: b[1] == 1}) != nil {
						return
					}
				} else if l.conn.SendDatagram(b) != nil {
					return
				}
			case first = <-q:
			case <-gateTick:
				started = l.schedule.gate.release()
				gateTick = nil
				if carry.n > 0 {
					carried = carry.take(owned[:])
					first = owned[0]
					break
				}
				select {
				case first = <-l.queue:
				default:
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
				if l.smallBatch && meshSmallUDP(first.data[:first.n]) {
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
				accepted := packets[:0]
				routes, addresses := batch.routes, batch.addresses
				if n > 1 && l.meshServer != nil {
					batch.refresh(l.meshServer)
				}
				hasTCP := false
				// Protect the first batch validated against a new routing snapshot.
				small.priority = routes != batch.routes || addresses != batch.addresses
				if n > 8 && l.smallBatch && singleP && !small.priority && small.streak >= 3 && l.history != nil && ackTimer != nil {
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
					if l.meshServer != nil && n > 1 && len(p) <= mtu && meshSmallUDP(p) {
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
						l.stats.drops.Add(1)
						continue
					}
					if reliable == nil && (l.packetPipe == nil || len(p) < 20 || p[9] != 6) {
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
					err = reliable.sendIPs(accepted)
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

					beforeSmall := small.seq
					for remaining := accepted; len(remaining) > 0; {
						p := remaining[0]
						if l.smallBatch && meshSmallUDP(p) && (small.streak >= 3 || len(remaining) > 1 && meshSmallUDP(remaining[1])) {
							var used int
							used, err = small.send(l, remaining, time.Now())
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
							wireID = repair.protect(p, id, l.meshQUIC, time.Now())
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
				if gateTick == nil && l.smallBatch && singleP && small.streak >= 3 && meshSmallUDP(first.data[:first.n]) && ackTimer != nil {
					now := time.Now()
					dense := small.count >= 2 && (l.history == nil || !l.history.busy()) && now.Sub(small.saved) < 8*time.Millisecond && now.UnixNano()-l.meshQUIC.lastLoss.Load() > int64(time.Second)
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
		if l.repairStream != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer l.repairStream.CancelRead(0)
				readMeshRepairs(l.repairStream, consume)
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
	for {
		var m peerMessage
		if l.heartbeat > 0 {
			l.stream.SetReadDeadline(time.Now().Add(6 * l.heartbeat))
		}
		limit := uint32(4096)
		if l.meshControl {
			limit = 64 << 10
			if l.multiHop {
				limit = 256 << 10
			}
		}
		if err := readJSONLimit(l.stream, &m, limit); err != nil {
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
