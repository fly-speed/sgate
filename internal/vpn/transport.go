package vpn

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type networkSetupError struct{ err error }

func (e *networkSetupError) Error() string { return "configure VPN network: " + e.err.Error() }

type peer struct {
	interactive       bool
	controlMu         sync.Mutex
	controlMessage    func(peerMessage) error
	peerSession       *peerServerSession
	direct            *peerClient
	trafficGeneration string
	onlineID          string // published after the welcome, protected by Server.mu
	trafficTX         atomic.Uint64
	trafficRX         atomic.Uint64
	noiseTX           atomic.Uint64
	noiseRX           atomic.Uint64
	account           string
	accountMessage    string
	accountProof      []byte
	accountRevoked    atomic.Bool
	noRelay           atomic.Bool
	conn              connection
	control           controlChannel
	id                string
	ip                netip.Addr
	queue             *packetQueue
	padding           bool
	flow              *datagramFlow
	started           time.Time
	lastBusiness      atomic.Int64
	noisePausedUntil  atomic.Uint64
}

func (p *peer) enqueue(packet []byte, stats *Stats) {
	p.queue.push(packet, time.Now(), stats)
}
func (p *peer) run(ctx context.Context, c Config, receive func([]byte) error, receiveBatch ...func([][]byte) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.started = time.Now()

	bulkSize := min(1000, c.MTU*3/4)
	workers := 3
	q, isQUIC := p.conn.(quicConnection)
	var lane *interactiveQueue
	if isQUIC && p.interactive {
		workers += 2
		lane = &interactiveQueue{frames: make(chan []byte, 8)}
	}
	done := make(chan error, workers)
	// The TUN and forwarding callbacks expect a single consumer per peer.
	var delivery sync.Mutex
	deliver := func(packets [][]byte) error {
		if lane != nil {
			delivery.Lock()
			defer delivery.Unlock()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, packet := range packets {
			if !isPathProbeIP(packet) {
				p.businessActivity()
				break
			}
		}
		began := time.Now()
		defer func() { storeMax(&c.Stats.tunWriteMax, uint64(time.Since(began))) }()
		if len(receiveBatch) > 0 {
			return receiveBatch[0](packets)
		}
		for _, packet := range packets {
			if err := receive(packet); err != nil {
				return err
			}
		}
		return nil
	}
	if lane != nil {
		go func() { done <- lane.write(ctx, q.Conn, c.Stats) }()
		go func() {
			stream, err := q.AcceptUniStream(ctx)
			if err == nil {
				var single [1][]byte
				err = readInteractive(stream, c.MTU, func(packet []byte) error {
					c.Stats.interactiveRX.Add(1)
					single[0] = packet
					return deliver(single[:])
				})
			}
			done <- err
		}()
	}
	go func() {
		var id uint64
		var ticker *time.Ticker
		var tick <-chan time.Time
		var previous LiveConfig
		var unsupported bool
		_, udp := p.conn.(*udpConnection)
		_, quicDatagram := p.conn.(quicConnection)
		var lastBulk time.Time
		pacer := noisePacer{last: time.Now()}
		defer func() {
			if ticker != nil {
				ticker.Stop()
			}
			if unsupported {
				c.Stats.noiseUnsupported.Add(-1)
			}
		}()

		reliable, _ := p.conn.(*recordConnection)
		if reliable != nil || udp || quicDatagram {
			p.queue.enableReliablePool()
		}
		var batchStorage [reliableBatchPackets][]byte
		var acceptedStorage [reliableBatchPackets][]byte
		var fragmentWorkspace []byte
		if udp || quicDatagram {
			fragmentWorkspace = make([]byte, headerSize+fragmentPayload)
		}
		udpBatch, _ := p.conn.(interface{ SendDatagrams([][]byte) error })
		var datagramBuffer [reliableBatchPackets][headerSize + fragmentPayload]byte
		var datagrams [reliableBatchPackets][]byte
		send := func(packets [][]byte) error {
			// Keep all popped ownership tokens, including policy-rejected packets,
			// intact until the synchronous writer returns them to the queue pool.
			accepted := acceptedStorage[:0]
			batched := datagrams[:0]
			defer clear(datagrams[:])
			total := 0
			for _, packet := range packets {
				if c.server {
					src, _, valid := ipv4(packet, c.MTU)
					policy := c.Live.Snapshot()
					if valid && src != c.gateway() {
						clientSource := c.Network.Contains(src)
						if c.Mesh != nil {
							owner, exists := c.Mesh.owner(src)
							clientSource = exists && src != owner.IP && owner.Pool.Contains(src)
						}
						if (clientSource && (!policy.AllowClientToClient || p.noRelay.Load())) || (!clientSource && !publicDestination(src) && !policy.AllowPrivate && !c.meshNode(src)) {
							c.Stats.drops.Add(1)
							continue
						}
					}
				}
				if reliable != nil {
					accepted = append(accepted, packet)
					if !isPathProbeIP(packet) {
						total += len(packet)
					}
					continue
				}
				if lane != nil && interactiveIP(packet) {
					if lane.enqueue(packet, time.Now()) {
						total += len(packet)
						continue
					}
					c.Stats.interactiveFallback.Add(1)
				}
				if clampTCPMSS(packet, c.MTU) {
					c.Stats.mssClamped.Add(1)
				}
				id++
				sendFragment := p.sendDatagram
				if udpBatch != nil && len(packets) > 1 {
					sendFragment = func(data []byte) error {
						if len(batched) == len(datagramBuffer) {
							return io.ErrShortBuffer
						}
						frame := datagramBuffer[len(batched)][:len(data)]
						copy(frame, data)
						batched = append(batched, frame)
						return nil
					}
				}
				if err := fragmentsBuffer(packet, id, sendFragment, fragmentWorkspace); err != nil {
					var tooLarge *quic.DatagramTooLargeError
					if errors.As(err, &tooLarge) {
						c.Stats.drops.Add(1)
						continue
					}
					return err
				}
				if !isPathProbeIP(packet) {
					total += len(packet)
				}
			}
			if len(batched) > 0 {
				if err := udpBatch.SendDatagrams(batched); err != nil {
					return err
				}
			}
			if reliable != nil {
				err := reliable.sendIPs(accepted)
				clear(acceptedStorage[:])
				if err != nil {
					return err
				}
			}
			if total > 0 {
				c.Stats.tx.Add(uint64(total))
				p.trafficTX.Add(uint64(total))
				p.businessActivity()
			}
			return nil
		}

		for {
			live, changed := c.Live.Watch()
			if live != previous {

				pacer = noisePacer{last: time.Now()}
				if ticker != nil {
					ticker.Stop()
					ticker = nil
					tick = nil
				}
				if p.padding && live.Noise.Rate > 0 && (live.Noise.Idle || live.Noise.Traffic) {
					ticker = time.NewTicker(noiseTick)
					tick = ticker.C
				}
				if want := !p.padding && live.Noise.Rate > 0; want != unsupported {
					if want {
						c.Stats.noiseUnsupported.Add(1)
					} else {
						c.Stats.noiseUnsupported.Add(-1)
					}
					unsupported = want
				}
				previous = live
			}
			if ctx.Err() != nil {
				done <- ctx.Err()
				return
			}
			// Leave packets in the scheduler while QUIC is congested, so a
			// bulk flow cannot fill the library FIFO ahead of new short flows.
			if p.flow != nil && p.queue.len() > 0 {
				if err := p.waitForAdmission(ctx, c.Stats); err != nil {
					done <- err
					return
				}
			}
			var packets [][]byte
			if reliable != nil {
				packets = p.queue.popBatch(batchStorage[:0], time.Now(), c.Stats, reliable.batchBytes(), 3)
			} else if udp && live.UDPSendInterval == 0 || quicDatagram {
				// Preserve DRR order while amortizing queue locks and accounting.
				// Keep a four-IP bound and charge QUIC admission by fragment count.
				limit := 4
				if p.flow != nil {
					credits := int(max(1, p.flow.admissionLimit()-p.flow.pending()))
					packets = p.queue.popDatagramBatch(batchStorage[:0:limit], time.Now(), c.Stats, credits)
				} else {
					packets = p.queue.popBatch(batchStorage[:0:limit], time.Now(), c.Stats, limit*(1500+headerSize), headerSize)
				}
			} else if packet := p.queue.pop(time.Now(), c.Stats); packet != nil {
				packets = append(batchStorage[:0], packet)
			}
			if len(packets) > 0 {
				packet := packets[0]
				// Space out bulk UDP writes without pacing short packets or
				// adding acknowledgements to the business data path.
				if udp && len(packet) >= 500 && live.UDPSendInterval > 0 {
					if wait := time.Until(lastBulk.Add(live.UDPSendInterval)); wait > 0 {
						timer := time.NewTimer(wait)
						select {
						case <-timer.C:
						case <-ctx.Done():
							timer.Stop()
							done <- ctx.Err()
							return
						}
					}
					lastBulk = time.Now()
				}
				began := time.Now()
				for _, packet := range packets {
					if len(packet) >= bulkSize {
						p.noteNoisePressure(began)
						break
					}
				}
				err := send(packets)
				if reliable != nil || udp || quicDatagram {
					p.queue.releaseSentPackets(packets)
				}
				clear(batchStorage[:])
				ended := time.Now()
				waited := ended.Sub(began)
				storeMax(&c.Stats.sendWaitMax, uint64(waited))
				if waited >= noiseSlowWrite {
					p.noteNoisePressure(ended)
				}
				if err != nil {
					done <- err
					return
				}
				continue
			}
			select {
			case <-ctx.Done():
				done <- ctx.Err()
				return
			case <-p.queue.ready:
			case <-changed:
			case <-tick:
				noiseConfig := c
				noiseConfig.Noise = c.Live.Snapshot().Noise
				if err := p.sendNoise(time.Now(), noiseConfig, &pacer); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	go func() {
		r := reassembler{stats: c.Stats}
		reliable, _ := p.conn.(*recordConnection)
		batchReceiver, _ := p.conn.(interface {
			receiveDatagrams(context.Context, [][]byte) ([][]byte, error)
		})
		var dataStorage, packetStorage [reliableBatchPackets][]byte
		consume := func(dataBatch [][]byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var err error
			packets := packetStorage[:0]
			bulk := false
			now := time.Now()
			for _, data := range dataBatch {
				if len(data) >= 2 && data[0] == 1 && data[1] == 1 {
					if p.padding && len(data) > 2 && len(data) <= fragmentPayload+2 {
						c.Stats.noiseRX.Add(uint64(len(data) - 2))
						p.noiseRX.Add(uint64(len(data) - 2))
					} else {
						c.Stats.drops.Add(1)
					}
					continue
				}
				var packet []byte
				var decodeErr error
				if reliable != nil && len(data) >= 2 && data[0] == 2 && data[1] == 0 {
					packet = data[2:]
				} else {
					packet, decodeErr = r.pushBorrowed(data, c.MTU, now)
				}
				if decodeErr != nil {
					c.Stats.drops.Add(1)
					continue
				}
				if packet == nil {
					continue
				}
				if reliable == nil && clampTCPMSS(packet, c.MTU) {
					c.Stats.mssClamped.Add(1)
				}
				packets = append(packets, packet)
				bulk = bulk || len(packet) >= bulkSize
			}
			if len(packets) > 0 {
				if bulk {
					p.noteNoisePressure(time.Now())
				}
				err = deliver(packets)
			}
			clear(packetStorage[:])
			return err
		}
		var directReceiver interface {
			setPacketHandler(context.Context, func([][]byte) error) error
		}
		if reliable != nil && reliable.packetHandler != nil {
			directReceiver = reliable
		}
		if udp, ok := p.conn.(*udpConnection); ok && udp.packetHandler != nil {
			directReceiver = udp
		}
		if directReceiver != nil {
			if err := directReceiver.setPacketHandler(ctx, consume); err != nil {
				done <- err
				return
			}
			// The transport reader owns decoding and delivery until the connection closes.
			// This worker stays alive so normal peer shutdown still joins all workers.
			select {
			case <-ctx.Done():
				done <- ctx.Err()
			case <-p.conn.Context().Done():
				if reliable != nil {
					done <- reliable.failure()
				} else {
					done <- io.EOF
				}
			}
			return
		}
		for {
			var dataBatch [][]byte
			var err error
			if batchReceiver != nil && len(receiveBatch) > 0 {
				dataBatch, err = batchReceiver.receiveDatagrams(ctx, dataStorage[:0])
			} else {
				var data []byte
				data, err = p.conn.ReceiveDatagram(ctx)
				if err == nil {
					dataBatch = append(dataStorage[:0], data)
				}
			}
			if err == nil {
				err = consume(dataBatch)
			}
			clear(dataStorage[:])
			if err != nil {
				done <- err
				return
			}
		}
	}()

	go func() {
		if p.controlMessage != nil {
			for {
				var m peerMessage
				err := readJSON(p.control, &m)
				if err == nil {
					err = p.controlMessage(m)
				}
				if err != nil {
					done <- err
					return
				}
			}
		}
		var b [1]byte
		_, err := p.control.Read(b[:])
		if err == nil {
			err = errors.New("unexpected VPN control data")
		}
		done <- err
	}()
	var result error
	remaining := workers
	select {
	case result = <-done:
		remaining--
	case <-ctx.Done():
		result = ctx.Err()
	}
	cancel()
	p.conn.CloseWithError(0, "VPN connection ended")
	// All workers are bounded and close with the QUIC connection.
	for i := 0; i < remaining; i++ {
		<-done
	}
	return result
}

type serverAccountPolicy struct {
	noRelay  map[string]bool
	required bool
	verify   func(string, []byte, []byte) bool
}

func (p *serverAccountPolicy) accepts(username, message string, proof []byte) bool {
	return p.required && p.verify != nil && username != "" && p.verify(username, []byte(message), proof)
}

func (s *Server) UpdateAccounts(config Config) {
	policy := &serverAccountPolicy{required: config.RequireAccount, verify: config.VerifyAccount, noRelay: config.noRelayAccounts}
	s.mu.Lock()
	s.accounts.Store(policy)
	var revoked []*peer
	for ip, p := range s.peers {
		if p.account != "" && !policy.accepts(p.account, p.accountMessage, p.accountProof) {
			p.accountRevoked.Store(true)
			delete(s.peers, ip)
			revoked = append(revoked, p)
		} else {
			p.noRelay.Store(policy.noRelay[p.account])
		}
	}
	s.mu.Unlock()
	for _, p := range revoked {
		p.conn.CloseWithError(0, "VPN account changed or revoked")
	}
}

type Server struct {
	turn           *turnService
	mesh           *meshNetwork
	peerListener   *overlayListener
	accounts       atomic.Pointer[serverAccountPolicy]
	udp            net.Listener
	udpConns       sync.Map
	cfg            Config
	dev            Device
	listener       *quic.Listener
	tcp            net.Listener
	http           *http.Server
	incoming       chan connection
	acceptErr      chan error
	closed         chan struct{}
	reliableConns  sync.Map
	handlerMu      sync.Mutex
	handlerWG      sync.WaitGroup
	handlersClosed bool
	transport      *quic.Transport
	packet         net.PacketConn
	mu             sync.Mutex
	peers          map[netip.Addr]*peer
	writeMu        sync.Mutex
	once           sync.Once
	wg             sync.WaitGroup
}

func ListenServer(config Config, dev Device) (*Server, error) {
	c, err := config.normalized(true)
	if err != nil {
		return nil, err
	}
	if dev == nil {
		return nil, errors.New("VPN packet device required")
	}
	if (c.Address != "" || c.TCPListen != "") && len(c.TLS.Certificates) == 0 && c.TLS.GetCertificate == nil {
		return nil, errors.New("VPN server certificate required")
	}
	s := &Server{cfg: c, dev: dev, peers: make(map[netip.Addr]*peer), incoming: make(chan connection), acceptErr: make(chan error, 2), closed: make(chan struct{})}
	if c.Mesh != nil {
		s.mesh, err = listenMesh(s)
		if err != nil {
			return nil, err
		}
	}
	if c.PeerListen != "" {
		s.peerListener, err = listenPeerRendezvous(c)
		if err != nil {
			if s.mesh != nil {
				s.mesh.close()
			}
			return nil, err
		}
	}
	s.UpdateAccounts(c)
	ok := false
	defer func() {
		if !ok {
			if s.turn != nil {
				s.turn.close()
			}
			if s.mesh != nil {
				s.mesh.close()
			}
			if s.peerListener != nil {
				s.peerListener.Close()
			}
			if s.udp != nil {
				s.udp.Close()
			}
			if s.tcp != nil {
				s.tcp.Close()
			}
		}
	}()
	if c.TURN != nil {
		s.turn, err = listenTURN(c.TURN, c.TLS)
		if err != nil {
			return nil, err
		}
	}
	if c.TCPListen != "" {
		if err := s.listenReliable(); err != nil {
			return nil, err
		}
	}
	if c.UDPListen != "" {
		if err := s.listenUDP(); err != nil {
			return nil, err
		}
	}
	if c.Address == "" {
		ok = true
		return s, nil
	}
	udp, err := net.ListenPacket("udp", c.Address)
	if err != nil {
		if s.tcp != nil {
			s.tcp.Close()
		}
		return nil, err
	}
	var admitted atomic.Int64
	tr := &quic.Transport{Conn: udp, ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
		if admitted.Add(1) > int64(max(c.Live.Snapshot().MaxClients, int(c.Stats.active.Load()))+16) {
			admitted.Add(-1)
			return nil, errors.New("VPN connection limit")
		}
		context.AfterFunc(ctx, func() { admitted.Add(-1) })
		return context.WithValue(ctx, flowContextKey{}, newDatagramFlow()), nil
	}}
	listener, err := tr.Listen(c.TLS, vpnQUICConfig(c.Stats))
	if err != nil {
		tr.Close()
		udp.Close()
		if s.tcp != nil {
			s.tcp.Close()
		}
		return nil, err
	}
	s.listener, s.transport, s.packet = listener, tr, udp
	ok = true
	return s, nil
}
func (s *Server) Addr() net.Addr {
	if s.listener != nil {
		return s.listener.Addr()
	}
	if s.tcp == nil {
		return s.udp.Addr()
	}
	return s.tcp.Addr()
}
func (s *Server) UDPAddr() net.Addr {
	if s.udp != nil {
		return s.udp.Addr()
	}
	return nil
}
func (s *Server) TCPAddr() net.Addr {
	if s.tcp != nil {
		return s.tcp.Addr()
	}
	return nil
}
func (s *Server) Close() error {
	s.once.Do(func() {
		s.handlerMu.Lock()
		s.handlersClosed = true
		s.handlerMu.Unlock()
		close(s.closed)
		// Both client and mesh record readers can synchronously deliver to TUN.
		// Release blocked device writes before joining either transport's readers.
		s.dev.Close()
		if s.turn != nil {
			s.turn.close()
		}
		if s.mesh != nil {
			s.mesh.close()
		}
		if s.peerListener != nil {
			s.peerListener.Close()
		}
		if s.udp != nil {
			s.udp.Close()
		}
		s.udpConns.Range(func(k, v any) bool { k.(net.Conn).Close(); return true })
		if s.listener != nil {
			s.listener.Close()
		}
		if s.http != nil {
			s.http.Close()
		}
		if s.tcp != nil {
			s.tcp.Close()
		}
		s.reliableConns.Range(func(k, v any) bool { k.(*recordConnection).CloseWithError(0, "VPN stopped"); return true })
		s.mu.Lock()
		for _, p := range s.peers {
			p.conn.CloseWithError(0, "VPN stopped")
		}
		s.mu.Unlock()
		if s.transport != nil {
			s.transport.Close()
		}
		if s.packet != nil {
			s.packet.Close()
		}
	})
	return nil
}
func (s *Server) Serve(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { s.Close() })
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.watchPeerPolicy(ctx) }()
	if s.mesh != nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.mesh.serve(ctx) }()
	}
	if s.peerListener != nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.servePeerRendezvous(ctx) }()
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.servePeerSTUN(ctx) }()
	}
	defer stop()
	deviceErr := make(chan error, 1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		reader := newDevicePacketReader(s.dev)
		if s.mesh != nil {
			reader.enableMeshPrefix()
		}
		var localHosts meshHostBatch
		var targets [reliableBatchPackets]*peer
		var storage [reliableBatchPackets][]byte
		for {
			packets, err := reader.read()
			if err != nil {
				if ctx.Err() == nil {
					select {
					case <-s.closed:
						return
					default:
					}
					deviceErr <- fmt.Errorf("VPN device read: %w", err)
					cancel()
				}
				return
			}
			if s.mesh != nil && len(packets) > 1 && meshSmallUDP(packets[0]) {
				packets = localHosts.enqueueLocalPrefix(s, packets)
				if len(packets) == 0 {
					continue
				}
			}
			if s.mesh != nil && len(packets) == 1 {
				if link := localHosts.tunHost(s, packets[0]); link != nil && link.enqueueSmall(packets[0], false, "") {
					continue
				}
			}
			packets = reader.limitFallback(packets)
			s.mu.Lock()
			if s.mesh != nil && len(packets) > 1 && s.sendMeshTUNBatch(packets) {
				s.mu.Unlock()
				continue
			}
			for i, packet := range packets {
				_, dst, valid := ipv4(packet, s.cfg.MTU)
				if valid {
					targets[i] = s.peers[dst]
					if targets[i] == nil && s.mesh != nil && s.mesh.send(dst, packet) {
						continue
					}
				}
				if targets[i] == nil {
					s.cfg.Stats.drops.Add(1)
				}
			}
			s.mu.Unlock()
			var target *peer
			batch := storage[:0]
			flush := func() {
				if len(batch) > 0 {
					target.queue.pushBatch(batch, time.Now(), s.cfg.Stats)
					clear(batch)
					batch = storage[:0]
				}
			}
			for i, packet := range packets {
				p := targets[i]
				targets[i] = nil
				if p == nil {
					continue
				}
				if p != target {
					flush()
					target = p
				}
				batch = append(batch, packet)
			}
			flush()
		}
	}()
	var result error
	s.acceptConnections(ctx)
acceptLoop:
	for {
		select {
		case conn := <-s.incoming:
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.accept(ctx, conn) }()
		case err := <-s.acceptErr:
			if ctx.Err() == nil {
				result = err
			}
			break acceptLoop
		case <-s.closed:
			break acceptLoop
		case <-ctx.Done():
			break acceptLoop
		}
	}
	cancel()
	s.Close()
	s.wg.Wait()
	s.handlerWG.Wait()
	select {
	case err := <-deviceErr:
		return err
	default:
		return result
	}
}
func (s *Server) accept(ctx context.Context, conn connection) {
	defer conn.CloseWithError(0, "VPN session ended")
	authCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	control, err := conn.AcceptStream(authCtx)
	if err != nil {
		return
	}
	control.SetDeadline(time.Now().Add(10 * time.Second))
	var preface [1]byte
	if _, err = io.ReadFull(control, preface[:]); err != nil || preface[0] != 1 {
		return
	}
	challenge, err := randomNonce()
	if err != nil {
		return
	}
	accounts := s.accounts.Load()
	if accounts.required {
		challenge = accountChallengePrefix + challenge
	} else {
		challenge = assignmentChallengePrefix + challenge
	}
	_, isQUIC := conn.(quicConnection)
	if isQUIC {
		challenge += interactiveCapability
	}
	if s.peerListener != nil {
		if s.cfg.PeerAdvertise != "" {
			challenge += ":peer-host-v1"
		}
		challenge += ":ice-v1:peer-aux-v1:peer-v1"
	}
	if writeJSON(control, challenge) != nil {
		return
	}
	var h hello
	if readJSON(control, &h) != nil {
		s.cfg.Stats.auth.Add(1)
		if s.cfg.Logf != nil {
			s.cfg.Logf("VPN authentication rejected: peer=%s reason=invalid-hello", conn.RemoteAddr())
		}
		conn.CloseWithError(authInvalidHelloCode, "invalid VPN authentication message")
		return
	}
	if (h.Interactive && !isQUIC) || !hmac.Equal([]byte(h.Proof), []byte(proof(s.cfg.Key, challenge, h))) {
		s.cfg.Stats.auth.Add(1)
		if s.cfg.Logf != nil {
			s.cfg.Logf("VPN authentication rejected: peer=%s probe=%t reason=shared-key-mismatch", conn.RemoteAddr(), h.Probe)
		}
		conn.CloseWithError(authKeyMismatchCode, "VPN shared key mismatch")
		return
	}
	identity := h.ID
	var account string
	var accountProof []byte
	if accounts.required {
		accountProof, err = hex.DecodeString(h.AccountProof)
		if err != nil || !accounts.accepts(h.Username, h.Proof, accountProof) {
			s.cfg.Stats.auth.Add(1)
			reject(control, "VPN account authentication failed; check username and password")
			return
		}
		account = h.Username
		identity = account + ":" + h.ID
	}
	ip, err := netip.ParseAddr(h.IP)
	reason := ""
	switch {
	case h.Network != s.cfg.Network.String():
		reason = "VPN network mismatch; expected vpn-network=" + s.cfg.Network.String()
	case h.MTU != s.cfg.MTU:
		reason = fmt.Sprintf("VPN MTU mismatch; expected vpn-mtu=%d", s.cfg.MTU)
	case h.IP != "" && (err != nil || !s.cfg.clientIPValid(ip)):
		reason = "invalid vpn-client-ip; choose an unused client host in " + s.cfg.Network.String()
	case len(h.ID) != 64:
		reason = "invalid VPN client identity"
	case !conn.supportsPackets():
		reason = "QUIC DATAGRAM was not negotiated"
	}
	if reason != "" {
		s.cfg.Stats.auth.Add(1)
		if s.cfg.Logf != nil {
			s.cfg.Logf("VPN authentication rejected: peer=%s probe=%t reason=%s", conn.RemoteAddr(), h.Probe, reason)
		}
		reject(control, reason)
		return
	}
	s.mu.Lock()
	// Account updates and peer registration share this lock. A handshake
	// started with old credentials cannot attach after they are revoked.
	current := s.accounts.Load()
	if current != accounts && (current.required != accounts.required ||
		(current.required && !current.accepts(account, h.Proof, accountProof))) {
		s.mu.Unlock()
		s.cfg.Stats.auth.Add(1)
		reject(control, "VPN account authentication changed; reconnect with current credentials")
		return
	}
	if h.Probe {
		if h.IP == "" {
			ip = s.allocateIPLocked(identity)
			if !ip.IsValid() {
				ip = s.cfg.Network.Addr().Next().Next()
				if s.cfg.Mesh != nil {
					ip = s.cfg.Mesh.local().Pool.Addr().Next()
					if ip == s.cfg.Mesh.local().IP {
						ip = ip.Next()
					}
				}
			}
		}
		s.mu.Unlock()
		s.serveProbe(authCtx, conn, control, challenge, h, ip)
		return
	}
	if h.IP == "" {
		ip = s.allocateIPLocked(identity)
	}
	if !ip.IsValid() {
		s.mu.Unlock()
		reject(control, "VPN address pool exhausted")
		return
	}
	flow, _ := conn.Context().Value(flowContextKey{}).(*datagramFlow)
	p := &peer{interactive: h.Interactive, trafficGeneration: time.Now().UTC().Format(time.RFC3339Nano), conn: conn, control: control, id: identity, ip: ip, account: account, accountMessage: h.Proof, accountProof: accountProof, queue: newPacketQueue(s.cfg.QueueMaxAge, s.cfg.Live), padding: h.Padding, flow: flow}
	p.noRelay.Store(current.noRelay[account])
	old := s.peers[ip]
	if (old != nil && old.id != identity) || (old == nil && len(s.peers) >= s.cfg.Live.Snapshot().MaxClients) {
		s.mu.Unlock()
		reject(control, "VPN address in use or client limit reached")
		return
	}
	s.peers[ip] = p
	s.mu.Unlock()
	if old != nil {
		old.conn.CloseWithError(0, "VPN client reconnected")
	}
	defer func() {
		s.mu.Lock()
		if s.peers[ip] == p {
			delete(s.peers, ip)
		}
		s.mu.Unlock()
	}()
	reply := welcome{Padding: h.Padding, IP: ip.String(), Gateway: s.cfg.gateway().String(), Network: s.cfg.Network.String(), MTU: s.cfg.MTU}
	if err := s.preparePeerSession(p, h, &reply); err != nil {
		return
	}
	reply.Proof = welcomeProof(s.cfg.Key, challenge, h, reply)
	if writeJSON(control, reply) != nil {
		return
	}
	s.mu.Lock()
	p.onlineID = rand.Text()
	if p.peerSession != nil {
		p.peerSession.ready = true
	}
	s.mu.Unlock()
	control.SetDeadline(time.Time{})
	s.cfg.Stats.connections.Add(1)
	s.cfg.Stats.active.Add(1)
	defer s.cfg.Stats.active.Add(-1)
	if s.cfg.Logf != nil {
		s.cfg.Logf("VPN client connected: address=%s peer=%s", ip, conn.RemoteAddr())
	}
	var accepted [reliableBatchPackets][]byte
	_ = p.run(ctx, s.cfg, nil, func(packets [][]byte) error {
		err := s.receivePackets(p, packets, accepted[:0])
		clear(accepted[:])
		return err
	})
}

// Every IP record is authenticated and checked before it enters a TUN batch.
// Client-to-client switching remains separate from host/network delivery.
func (s *Server) receivePackets(p *peer, packets, accepted [][]byte) error {
	accepted = accepted[:0]
	for _, packet := range packets {
		src, dst, ok := ipv4(packet, s.cfg.MTU)
		gateway := s.cfg.gateway()
		if s.cfg.Mesh != nil && !s.cfg.Mesh.InternetEgress && !s.cfg.Network.Contains(dst) {
			s.cfg.Stats.drops.Add(1)
			continue
		}
		policy := s.cfg.Live.Snapshot()
		clientDestination := s.cfg.Network.Contains(dst) && dst != gateway
		if s.cfg.Mesh != nil {
			owner, exists := s.cfg.Mesh.owner(dst)
			clientDestination = exists && dst != owner.IP && owner.Pool.Contains(dst)
		}
		if !ok || src != p.ip || (clientDestination && (!policy.AllowClientToClient || p.noRelay.Load())) || (!clientDestination && dst != gateway && !publicDestination(dst) && !policy.AllowPrivate && !s.cfg.meshNode(dst)) {
			s.cfg.Stats.drops.Add(1)
			continue
		}
		if !dst.IsGlobalUnicast() || dst.IsLoopback() || dst.IsLinkLocalUnicast() {
			s.cfg.Stats.drops.Add(1)
			continue
		}
		if len(packet) == diagnosticSize && s.cfg.Network.Contains(dst) {
			packet = recordDiagnosticHop(packet, gateway)
		}
		if s.mesh != nil && dst != gateway && s.cfg.Network.Contains(dst) {
			owner, exists := s.cfg.Mesh.owner(dst)
			if !exists {
				s.cfg.Stats.drops.Add(1)
				continue
			}
			if owner.ID != s.cfg.Mesh.ID {
				if !s.mesh.send(dst, packet) {
					s.cfg.Stats.drops.Add(1)
				} else {
					if !isPathProbeIP(packet) {
						s.cfg.Stats.rx.Add(uint64(len(packet)))
						p.trafficRX.Add(uint64(len(packet)))
					}
				}
				continue
			}
		}
		if clientDestination {
			s.mu.Lock()
			target := s.peers[dst]
			if p.accountRevoked.Load() || target == nil || target.accountRevoked.Load() || target.noRelay.Load() {
				s.cfg.Stats.drops.Add(1)
			} else {
				target.enqueue(packet, s.cfg.Stats)
				if !isPathProbeIP(packet) {
					s.cfg.Stats.rx.Add(uint64(len(packet)))
					p.trafficRX.Add(uint64(len(packet)))
				}
			}
			s.mu.Unlock()
			continue
		}
		accepted = append(accepted, packet)
	}
	if len(accepted) == 0 {
		return nil
	}
	s.writeMu.Lock()
	if p.accountRevoked.Load() {
		s.writeMu.Unlock()
		return net.ErrClosed
	}
	n, err := writeDevicePackets(s.dev, accepted)
	s.writeMu.Unlock()
	var received uint64
	for _, packet := range accepted[:n] {
		received += uint64(len(packet))
	}
	if received > 0 {
		s.cfg.Stats.rx.Add(received)
		p.trafficRX.Add(received)
	}
	return err

}

func RunClient(parent context.Context, config Config, dev Device) error {
	c, err := config.normalized(false)
	if err != nil {
		return err
	}
	if dev == nil {
		return errors.New("VPN packet device required")
	}
	c.mobility = &clientMobility{wake: make(chan struct{}, 1)}
	id := c.ClientID
	if id == "" {
		id, err = randomNonce()
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var active atomic.Pointer[peer]
	var sessionCancel atomic.Pointer[context.CancelFunc]
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		watchClientNetwork(ctx, c, func() {
			c.mobility.changed.Store(true)
			c.mobility.recovering.Store(true)
			c.Stats.networkChanges.Add(1)
			select {
			case c.mobility.wake <- struct{}{}:
			default:
			}
			if stop := sessionCancel.Load(); stop != nil {
				(*stop)()
			}
			if p := active.Load(); p != nil {
				p.conn.CloseWithError(0, "physical network changed; reconnecting automatically")
			}
		})
	}()
	defer func() { cancel(); <-watchDone }()
	deviceErr := make(chan error, 1)
	readerDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { dev.Close() })
	defer stop()
	go func() {
		defer close(readerDone)
		reader := newDevicePacketReader(dev)
		var storage [reliableBatchPackets][]byte
		for {
			packets, err := reader.read()
			if err != nil {
				if ctx.Err() == nil {
					deviceErr <- err
					cancel()
				}
				return
			}
			p := active.Load()
			accepted := storage[:0]
			for _, packet := range packets {
				src, dst, ok := ipv4(packet, c.MTU)
				if !ok || p == nil || src != p.ip || whitelisted(c.IPWhitelist, dst) {
					c.Stats.drops.Add(1)
					continue
				}
				if p.direct != nil && p.direct.send(packet) {
					continue
				}
				accepted = append(accepted, packet)
			}
			if len(accepted) > 0 {
				if _, reliable := p.conn.(*recordConnection); reliable {
					if err := p.queue.pushReliableBatch(ctx, p.conn.Context(), accepted, c.Stats); err != nil && ctx.Err() != nil {
						return
					}
				} else {
					// Match the sender's bounded four-IP burst on a single P.
					// A sixteen-IP producer can otherwise outrun each four-IP
					// send before yielding again, causing avoidable local loss.
					// Never wait for queue space or hold short flows behind TUN.
					if len(accepted) > 1 && runtime.GOMAXPROCS(0) == 1 {
						for len(accepted) > 0 {
							n := min(4, len(accepted))
							p.queue.pushBatch(accepted[:n], time.Now(), c.Stats)
							accepted = accepted[n:]
							runtime.Gosched()
						}
					} else {
						p.queue.pushBatch(accepted, time.Now(), c.Stats)
					}
				}
			}
			clear(storage[:])
		}
	}()
	var cleanup func()
	defer func() {
		// Join the cancellation close before checking for Wintun removal.
		if runtime.GOOS == "windows" {
			dev.Close()
		}
		if cleanup != nil {
			cleanup()
		}
		if runtime.GOOS != "windows" {
			dev.Close()
		}
		<-readerDone
	}()
	retry := c.RetryMin
	for ctx.Err() == nil {
		if c.mobility.changed.Swap(false) {
			c.mobility.recovering.Store(true)
			select {
			case <-c.mobility.wake:
			default:
			}
			if cleanup != nil {
				cleanup()
				cleanup = nil
			}
			retry = c.RetryMin
		}
		sessionCtx, stopSession := context.WithCancel(ctx)
		sessionCancel.Store(&stopSession)
		if c.mobility.changed.Load() {
			sessionCancel.CompareAndSwap(&stopSession, nil)
			stopSession()
			continue
		}
		connections := c.Stats.connections.Load()
		err = clientConnection(sessionCtx, c, id, &active, dev, &cleanup)
		// Back off consecutive dial/authentication failures, rather than
		// accumulating delays across successfully established VPN sessions.
		if c.Stats.connections.Load() != connections {
			retry = c.RetryMin
		}
		sessionCancel.CompareAndSwap(&stopSession, nil)
		stopSession()
		var setup *networkSetupError
		if errors.As(err, &setup) && !c.mobility.recovering.Load() {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		if c.mobility.changed.Load() {
			continue
		}
		if c.mobility.recovering.Load() {
			retry = min(retry, time.Second)
		}
		if c.Logf != nil {
			c.Logf("VPN connection unavailable: %v; retry in %s", err, retry)
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-c.mobility.wake:
			timer.Stop()
		case <-timer.C:
		}
		retry = min(retry*2, c.RetryMax)
	}
	select {
	case err := <-deviceErr:
		return fmt.Errorf("VPN device read: %w", err)
	default:
		return nil
	}
}
func clientConnection(ctx context.Context, c Config, id string, active *atomic.Pointer[peer], dev Device, cleanup *func()) error {
	var flow *datagramFlow
	if c.Transport == "" || c.Transport == "quic" {
		flow = newDatagramFlow()
	}
	conn, err := dialConnection(context.WithValue(ctx, flowContextKey{}, flow), c, true)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "VPN reconnecting")
	if !conn.supportsPackets() {
		return errors.New("server did not negotiate QUIC DATAGRAM")
	}
	authCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	control, err := conn.OpenStreamSync(authCtx)
	if err != nil {
		return err
	}
	control.SetDeadline(time.Now().Add(10 * time.Second))
	// Opening a QUIC stream is lazy. A preface makes it visible to AcceptStream.
	if _, err = control.Write([]byte{1}); err != nil {
		return err
	}
	var challenge string
	if err = readJSON(control, &challenge); err != nil {
		return err
	}
	if !c.ClientIP.IsValid() && !strings.HasPrefix(challenge, assignmentChallengePrefix) {
		return errors.New("VPN server does not support automatic address assignment; update the server")
	}
	var peerCert tls.Certificate
	var peerKey string
	peerAux := c.Transport == "udp" && strings.Contains(challenge, peerAuxChallengeMarker)
	peerSupported := strings.HasSuffix(challenge, ":peer-v1") && (c.Transport != "udp" || peerAux)
	if c.PeerMode == "auto" && peerSupported {
		peerCert, peerKey, err = peerCertificate()
		if err != nil {
			return err
		}
	}
	requested := requestedIP(c.ClientIP)
	if requested == "" && c.mobility != nil {
		if previous := c.mobility.lastIP.Load(); previous != nil {
			requested = previous.String()
		}
	}
	h := hello{PeerICE: peerKey != "" && strings.Contains(challenge, ":ice-v1:") && c.ICE.Policy != "legacy", PeerAux: peerAux && peerKey != "", PeerKey: peerKey, Padding: strings.HasPrefix(challenge, paddingChallengePrefix), ID: id, IP: requested, Network: c.Network.String(), MTU: c.MTU}
	_, isQUIC := conn.(quicConnection)
	h.Interactive = isQUIC && strings.Contains(challenge, interactiveCapability)
	h.PeerHost = peerKey != "" && strings.Contains(challenge, ":peer-host-v1:")
	if err = signHello(c, challenge, &h); err != nil {
		return err
	}
	if err = writeJSON(control, h); err != nil {
		return err
	}
	var reply welcome
	if err = readJSON(control, &reply); err != nil {
		return err
	}
	if reply.Error != "" {
		if c.mobility != nil && !c.ClientIP.IsValid() && (strings.Contains(reply.Error, "address in use") || strings.Contains(reply.Error, "invalid vpn-client-ip")) {
			c.mobility.lastIP.Store(nil)
		}
		return errors.New(reply.Error)
	}
	if !hmac.Equal([]byte(reply.Proof), []byte(welcomeProof(c.Key, challenge, h, reply))) {
		return errors.New("invalid VPN server authentication proof")
	}
	assigned, assignErr := netip.ParseAddr(reply.IP)
	if assignErr != nil || !validAssignment(c.Network, assigned, reply.Gateway) || (c.ClientIP.IsValid() && assigned != c.ClientIP) || reply.Network != c.Network.String() || !validGateway(c.Network, reply.Gateway) || reply.MTU != c.MTU {
		return errors.New("invalid VPN server assignment")
	}
	// Dynamic assignments may change after reconnect or a server restart.
	// Remove the previous address and routes before installing the new assignment.
	if !c.ClientIP.IsValid() && *cleanup != nil {
		(*cleanup)()
		*cleanup = nil
	}
	if c.mobility != nil {
		previous := assigned
		c.mobility.lastIP.Store(&previous)
	}
	c.ClientIP = assigned
	if c.Assigned != nil {
		c.Assigned(assigned)
	}
	control.SetDeadline(time.Time{})
	p := &peer{interactive: h.Interactive, conn: conn, control: control, id: id, ip: c.ClientIP, queue: newPacketQueue(c.QueueMaxAge, c.Live), padding: h.Padding && reply.Padding, flow: flow}
	var deviceWriteMu sync.Mutex
	if c.PeerMode == "auto" && peerKey != "" && reply.PeerToken != "" && validPeerPort(reply.PeerPort) && (c.Transport != "udp" || (h.PeerAux && reply.PeerAux)) {
		direct, e := newPeerClient(conn.Context(), c, assigned, peerCert, p.sendControl, func(packet []byte) {
			deviceWriteMu.Lock()
			defer deviceWriteMu.Unlock()
			if _, err := writeDevicePackets(dev, [][]byte{packet}); err != nil {
				c.Stats.drops.Add(1)
				conn.CloseWithError(0, "direct TUN write failed")
			}
		})
		if e == nil {
			p.direct = direct
			direct.receiveBatch = func(packets [][]byte) {
				deviceWriteMu.Lock()
				_, err := writeDevicePackets(dev, packets)
				deviceWriteMu.Unlock()
				if err != nil {
					c.Stats.drops.Add(uint64(len(packets)))
					conn.CloseWithError(0, "direct TUN batch write failed")
				}
			}
			direct.iceEnabled = h.PeerICE && reply.PeerICE
			if c.mobility != nil {
				direct.onNetworkChange = func() {
					c.mobility.changed.Store(true)
					conn.CloseWithError(0, "physical network changed; reconnecting automatically")
				}
			}
			direct.relaySend = func(packet []byte) { p.enqueue(packet, c.Stats) }
			if h.PeerAux && reply.PeerAux {
				direct.aux = true
				direct.control = direct.sendAuxControl
			} else {
				p.controlMessage = direct.handle
			}
			defer direct.close()
		} else if c.Logf != nil {
			c.Logf("VPN P2P unavailable; using relay: %v", e)
		}
	}
	if c.Connected != nil && *cleanup == nil {
		undo, err := c.Connected()
		if err != nil {
			if undo != nil {
				undo()
			}
			return &networkSetupError{err: err}
		}
		if undo == nil {
			undo = func() {}
		}
		*cleanup = undo
	}
	if p.direct != nil {
		host, _, _ := net.SplitHostPort(c.Address)
		if h.PeerHost && reply.PeerHost != "" {
			host = reply.PeerHost
		}
		p.direct.start(reply.PeerToken, host, reply.PeerPort)
	}
	d := &diagnosticSession{gateway: reply.Gateway, p: p, network: c.Network, bypass: c.IPWhitelist, transport: c.Transport}
	c.Stats.diagnostic.Store(d)
	defer c.Stats.diagnostic.CompareAndSwap(d, nil)
	active.Store(p)
	if c.mobility != nil {
		c.mobility.recovering.Store(false)
	}
	defer active.CompareAndSwap(p, nil)
	c.Stats.connections.Add(1)
	c.Stats.active.Add(1)
	defer c.Stats.active.Add(-1)
	if c.Logf != nil {
		c.Logf("VPN connected: address=%s gateway=%s mtu=%d", c.ClientIP, reply.Gateway, c.MTU)
	}
	var accepted [reliableBatchPackets][]byte
	return p.run(ctx, c, nil, func(packets [][]byte) error {
		batch := accepted[:0]
		for _, packet := range packets {
			_, dst, ok := ipv4(packet, c.MTU)
			if !ok || dst != c.ClientIP {
				c.Stats.drops.Add(1)
				continue
			}
			if c.Stats.diagnosticReply(packet) || (p.direct != nil && p.direct.consumeRelayProbe(packet)) {
				continue
			}
			batch = append(batch, packet)
		}
		deviceWriteMu.Lock()
		n, err := writeDevicePackets(dev, batch)
		deviceWriteMu.Unlock()
		var received uint64
		for _, packet := range batch[:n] {
			received += uint64(len(packet))
		}
		c.Stats.rx.Add(received)
		clear(accepted[:])
		return err
	})
}

// FIN delivers the rejection before connection teardown discards queued stream
// bytes. A valid client closes promptly after reading it; stalled peers are bounded.
func reject(control controlChannel, reason string) {
	if writeJSON(control, welcome{Error: reason}) != nil {
		return
	}
	control.Close()
	control.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	control.Read(b[:])
}
