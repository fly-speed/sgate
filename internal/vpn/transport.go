package vpn

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type networkSetupError struct{ err error }

func (e *networkSetupError) Error() string { return "configure VPN network: " + e.err.Error() }

type peer struct {
	trafficGeneration string
	trafficTX         atomic.Uint64
	trafficRX         atomic.Uint64
	noiseTX           atomic.Uint64
	noiseRX           atomic.Uint64
	account           string
	accountMessage    string
	accountProof      []byte
	accountRevoked    atomic.Bool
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
func (p *peer) run(ctx context.Context, c Config, receive func([]byte) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.started = time.Now()

	bulkSize := min(1000, c.MTU*3/4)
	done := make(chan error, 3)
	go func() {
		var id uint64
		var ticker *time.Ticker
		var tick <-chan time.Time
		var previous LiveConfig
		var unsupported bool
		_, udp := p.conn.(*udpConnection)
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
		var batchStorage [reliableBatchPackets][]byte
		send := func(packets [][]byte) error {
			accepted := packets[:0]
			total := 0
			for _, packet := range packets {
				if c.server {
					src, _, valid := ipv4(packet, c.MTU)
					policy := c.Live.Snapshot()
					if valid && src != c.Network.Addr().Next() {
						clientSource := c.Network.Contains(src)
						if (clientSource && !policy.AllowClientToClient) || (!clientSource && !publicDestination(src) && !policy.AllowPrivate) {
							c.Stats.drops.Add(1)
							continue
						}
					}
				}
				if reliable != nil {
					accepted = append(accepted, packet)
					total += len(packet)
					continue
				}
				if clampTCPMSS(packet, c.MTU) {
					c.Stats.mssClamped.Add(1)
				}
				id++
				if err := fragments(packet, id, p.sendDatagram); err != nil {
					var tooLarge *quic.DatagramTooLargeError
					if errors.As(err, &tooLarge) {
						c.Stats.drops.Add(1)
						continue
					}
					return err
				}
				total += len(packet)
			}
			if reliable != nil {
				if err := reliable.sendIPs(accepted); err != nil {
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
				packets = p.queue.popBatch(batchStorage[:0], time.Now(), c.Stats, reliableBatchBytes, 3)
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
		for {
			data, err := p.conn.ReceiveDatagram(ctx)
			if err != nil {
				done <- err
				return
			}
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
			if _, reliable := p.conn.(*recordConnection); reliable && len(data) >= 2 && data[0] == 2 && data[1] == 0 {
				packet = data[2:]
			} else {
				packet, err = r.push(data, c.MTU, time.Now())
			}
			if err != nil {
				c.Stats.drops.Add(1)
				continue
			}
			if packet == nil {
				continue
			}
			if _, reliable := p.conn.(*recordConnection); !reliable && clampTCPMSS(packet, c.MTU) {
				c.Stats.mssClamped.Add(1)
			}
			p.businessActivity()
			began := time.Now()
			if len(packet) >= bulkSize {
				p.noteNoisePressure(began)
			}
			err = receive(packet)
			storeMax(&c.Stats.tunWriteMax, uint64(time.Since(began)))
			if err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		var b [1]byte
		_, err := p.control.Read(b[:])
		if err == nil {
			err = errors.New("unexpected VPN control data")
		}
		done <- err
	}()
	var result error
	remaining := 3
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
	required bool
	verify   func(string, []byte, []byte) bool
}

func (p *serverAccountPolicy) accepts(username, message string, proof []byte) bool {
	return p.required && p.verify != nil && username != "" && p.verify(username, []byte(message), proof)
}

func (s *Server) UpdateAccounts(config Config) {
	policy := &serverAccountPolicy{required: config.RequireAccount, verify: config.VerifyAccount}
	s.mu.Lock()
	s.accounts.Store(policy)
	var revoked []*peer
	for ip, p := range s.peers {
		if p.account != "" && !policy.accepts(p.account, p.accountMessage, p.accountProof) {
			p.accountRevoked.Store(true)
			delete(s.peers, ip)
			revoked = append(revoked, p)
		}
	}
	s.mu.Unlock()
	for _, p := range revoked {
		p.conn.CloseWithError(0, "VPN account changed or revoked")
	}
}

type Server struct {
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
	s.UpdateAccounts(c)
	ok := false
	defer func() {
		if !ok {
			if s.udp != nil {
				s.udp.Close()
			}
			if s.tcp != nil {
				s.tcp.Close()
			}
		}
	}()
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
	listener, err := tr.Listen(c.TLS, quicConfig(c.Stats))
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
		s.dev.Close()
	})
	return nil
}
func (s *Server) Serve(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	deviceErr := make(chan error, 1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buffer := make([]byte, 65535)
		for {
			n, err := s.dev.Read(buffer)
			if err != nil {
				if ctx.Err() == nil {
					deviceErr <- fmt.Errorf("VPN device read: %w", err)
					cancel()
				}
				return
			}
			packet := buffer[:n]
			_, dst, valid := ipv4(packet, s.cfg.MTU)
			if !valid {
				s.cfg.Stats.drops.Add(1)
				continue
			}
			s.mu.Lock()
			p := s.peers[dst]
			s.mu.Unlock()
			if p != nil {
				p.enqueue(packet, s.cfg.Stats)
			} else {
				s.cfg.Stats.drops.Add(1)
			}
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
	if !hmac.Equal([]byte(h.Proof), []byte(proof(s.cfg.Key, challenge, h))) {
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
	case h.IP != "" && (err != nil || !validClientIP(s.cfg.Network, ip)):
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
	p := &peer{trafficGeneration: time.Now().UTC().Format(time.RFC3339Nano), conn: conn, control: control, id: identity, ip: ip, account: account, accountMessage: h.Proof, accountProof: accountProof, queue: newPacketQueue(s.cfg.QueueMaxAge, s.cfg.Live), padding: h.Padding, flow: flow}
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
	reply := welcome{Padding: h.Padding, IP: ip.String(), Gateway: s.cfg.Network.Addr().Next().String(), Network: s.cfg.Network.String(), MTU: s.cfg.MTU}
	reply.Proof = welcomeProof(s.cfg.Key, challenge, h, reply)
	if writeJSON(control, reply) != nil {
		return
	}
	control.SetDeadline(time.Time{})
	s.cfg.Stats.connections.Add(1)
	s.cfg.Stats.active.Add(1)
	defer s.cfg.Stats.active.Add(-1)
	if s.cfg.Logf != nil {
		s.cfg.Logf("VPN client connected: address=%s peer=%s", ip, conn.RemoteAddr())
	}
	_ = p.run(ctx, s.cfg, func(packet []byte) error {
		src, dst, ok := ipv4(packet, s.cfg.MTU)
		gateway := s.cfg.Network.Addr().Next()
		policy := s.cfg.Live.Snapshot()
		clientDestination := s.cfg.Network.Contains(dst) && dst != gateway
		if !ok || src != ip || (clientDestination && !policy.AllowClientToClient) || (!clientDestination && dst != gateway && !publicDestination(dst) && !policy.AllowPrivate) {
			s.cfg.Stats.drops.Add(1)
			return nil
		}
		if !dst.IsGlobalUnicast() || dst.IsLoopback() || dst.IsLinkLocalUnicast() {
			s.cfg.Stats.drops.Add(1)
			return nil
		}
		if clientDestination {
			// Switch authenticated clients directly, without depending on host
			// TUN hairpin forwarding or applying the server-side private policy.
			s.mu.Lock()
			target := s.peers[dst]
			if p.accountRevoked.Load() || target == nil || target.accountRevoked.Load() {
				s.cfg.Stats.drops.Add(1)
			} else {
				target.enqueue(packet, s.cfg.Stats)
				s.cfg.Stats.rx.Add(uint64(len(packet)))
				p.trafficRX.Add(uint64(len(packet)))
			}
			s.mu.Unlock()
			return nil
		}
		s.writeMu.Lock()
		if p.accountRevoked.Load() {
			s.writeMu.Unlock()
			return net.ErrClosed
		}
		n, err := s.dev.Write(packet)
		s.writeMu.Unlock()
		if err == nil && n != len(packet) {
			err = io.ErrShortWrite
		}
		if err == nil {
			s.cfg.Stats.rx.Add(uint64(n))
			p.trafficRX.Add(uint64(n))
		}
		return err
	})
}

func RunClient(parent context.Context, config Config, dev Device) error {
	c, err := config.normalized(false)
	if err != nil {
		return err
	}
	if dev == nil {
		return errors.New("VPN packet device required")
	}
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
	deviceErr := make(chan error, 1)
	readerDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { dev.Close() })
	defer stop()
	go func() {
		defer close(readerDone)
		buffer := make([]byte, 65535)
		for {
			n, err := dev.Read(buffer)
			if err != nil {
				if ctx.Err() == nil {
					deviceErr <- err
					cancel()
				}
				return
			}
			src, dst, ok := ipv4(buffer[:n], c.MTU)
			p := active.Load()
			if !ok || p == nil || src != p.ip || whitelisted(c.IPWhitelist, dst) {
				c.Stats.drops.Add(1)
				continue
			}
			p.enqueue(buffer[:n], c.Stats)
		}
	}()
	var cleanup func()
	defer func() {
		if cleanup != nil {
			cleanup()
		}
		dev.Close()
		<-readerDone
	}()
	retry := c.RetryMin
	for ctx.Err() == nil {
		err = clientConnection(ctx, c, id, &active, dev, &cleanup)
		var setup *networkSetupError
		if errors.As(err, &setup) {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		if c.Logf != nil {
			c.Logf("VPN connection unavailable: %v; retry in %s", err, retry)
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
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
	conn, err := dialConnection(context.WithValue(ctx, flowContextKey{}, flow), c)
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
	h := hello{Padding: strings.HasPrefix(challenge, paddingChallengePrefix), ID: id, IP: requestedIP(c.ClientIP), Network: c.Network.String(), MTU: c.MTU}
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
		return errors.New(reply.Error)
	}
	if !hmac.Equal([]byte(reply.Proof), []byte(welcomeProof(c.Key, challenge, h, reply))) {
		return errors.New("invalid VPN server authentication proof")
	}
	assigned, assignErr := netip.ParseAddr(reply.IP)
	if assignErr != nil || !validClientIP(c.Network, assigned) || (c.ClientIP.IsValid() && assigned != c.ClientIP) || reply.Network != c.Network.String() || reply.Gateway != c.Network.Addr().Next().String() || reply.MTU != c.MTU {
		return errors.New("invalid VPN server assignment")
	}
	// Dynamic assignments may change after reconnect or a server restart.
	// Remove the previous address and routes before installing the new assignment.
	if !c.ClientIP.IsValid() && *cleanup != nil {
		(*cleanup)()
		*cleanup = nil
	}
	c.ClientIP = assigned
	if c.Assigned != nil {
		c.Assigned(assigned)
	}
	control.SetDeadline(time.Time{})
	p := &peer{conn: conn, control: control, id: id, ip: c.ClientIP, queue: newPacketQueue(c.QueueMaxAge, c.Live), padding: h.Padding && reply.Padding, flow: flow}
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
	active.Store(p)
	defer active.CompareAndSwap(p, nil)
	c.Stats.connections.Add(1)
	c.Stats.active.Add(1)
	defer c.Stats.active.Add(-1)
	if c.Logf != nil {
		c.Logf("VPN connected: address=%s gateway=%s mtu=%d", c.ClientIP, reply.Gateway, c.MTU)
	}
	return p.run(ctx, c, func(packet []byte) error {
		_, dst, ok := ipv4(packet, c.MTU)
		if !ok || dst != c.ClientIP {
			c.Stats.drops.Add(1)
			return nil
		}
		n, err := dev.Write(packet)
		if err == nil && n != len(packet) {
			err = io.ErrShortWrite
		}
		if err == nil {
			c.Stats.rx.Add(uint64(n))
		}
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
