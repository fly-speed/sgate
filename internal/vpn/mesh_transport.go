package vpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/dtls/v3"
	"github.com/pion/transport/v5/netctx"
)

// All four mesh transports authenticate the node certificate against the mesh
// CA. UDP uses certificate-based DTLS, never the client VPN's shared PSK.
type meshConnection struct {
	metrics  *meshQUICMetrics
	endpoint string
	probe    bool
	connection
	certs []*x509.Certificate
	wire  string
}

type meshListener struct {
	network   netip.Prefix
	probeGate chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	quic      *overlayListener
	udp       net.Listener
	tcp       net.Listener
	http      *http.Server
	incoming  chan *meshConnection
	active    sync.Map
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	once      sync.Once
	config    *MeshConfig
	stats     *Stats
}

func listenMeshTransports(c *MeshConfig, stats *Stats, network netip.Prefix) (*meshListener, error) {
	if c.accessRuntime == nil {
		c.accessRuntime = &meshAccessRuntime{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &meshListener{ctx: ctx, cancel: cancel, incoming: make(chan *meshConnection, 64), config: c, stats: stats, network: network, probeGate: make(chan struct{}, 16)}
	ok := false
	defer func() {
		if !ok {
			l.Close()
		}
	}()
	if c.Listen != "" {
		t := c.TLS.Clone()
		t.MinVersion = tls.VersionTLS13
		t.NextProtos = []string{meshProbeProtocol, meshProtocol}
		t.ClientAuth = tls.RequireAndVerifyClientCert
		var err error
		qc := meshQUICConfig()
		l.quic, err = listenOverlay(c.Listen, t, qc)
		if err != nil {
			return nil, err
		}
		log.Printf("mesh QUIC node=%q bbr=%t cubic=%t", c.ID, qc.UseBBRCongestionControl, qc.UseCubicCongestionControl)
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			for {
				q, err := l.quic.Accept(ctx)
				if err != nil {
					return
				}
				conn := &meshConnection{metrics: takeMeshQUICMetrics(q), connection: quicConnection{q}, certs: q.ConnectionState().TLS.PeerCertificates, wire: "quic"}
				if q.ConnectionState().TLS.NegotiatedProtocol == meshProbeProtocol {
					if !l.admit() {
						q.CloseWithError(1, "mesh stopped")
						continue
					}
					l.active.Store(conn, conn)
					go func() { defer l.wg.Done(); defer l.active.Delete(conn); l.serveProbeConnection(conn) }()
					continue
				}
				l.publish(conn)
			}
		}()
	}
	if c.UDPListen != "" {
		a, err := net.ResolveUDPAddr("udp4", c.UDPListen)
		if err != nil {
			return nil, err
		}
		options := []dtls.ServerOption{dtls.WithClientAuth(dtls.RequireAndVerifyClientCert), dtls.WithClientCAs(c.TLS.ClientCAs), dtls.WithListenConfig(udpListenConfig())}
		for _, o := range meshDTLSSecurity(c.TLS) {
			options = append(options, o)
		}
		options = append(options, dtls.WithSupportedProtocols(meshProbeProtocol, meshProtocol, udpReliableControlProtocol))
		l.udp, err = dtls.ListenWithOptions("udp4", a, options...)
		if err != nil {
			return nil, err
		}
		l.wg.Add(1)
		go l.acceptUDP()
	}
	if c.TCPListen != "" {
		raw, err := net.Listen("tcp4", c.TCPListen)
		if err != nil {
			return nil, err
		}
		t := c.TLS.Clone()
		t.MinVersion = tls.VersionTLS13
		t.ClientAuth = tls.RequireAndVerifyClientCert
		t.NextProtos = []string{"http/1.1"}
		l.tcp = tls.NewListener(newTLSReceiveListener(raw), t)
		l.http = &http.Server{ReadHeaderTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(l.serveReliable)}
		l.wg.Add(1)
		go func() { defer l.wg.Done(); _ = l.http.Serve(l.tcp) }()
	}
	ok = true
	return l, nil
}

func meshDTLSSecurity(t *tls.Config) []dtls.Option {
	return []dtls.Option{dtls.WithCertificates(t.Certificates...), dtls.WithRootCAs(t.RootCAs), dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret), dtls.WithSupportedProtocols(meshProtocol, udpReliableControlProtocol), dtls.WithReplayProtectionWindow(4096), dtls.WithMTU(udpFrameMax), dtls.WithFlightInterval(400 * time.Millisecond)}
}

func (l *meshListener) Addr() net.Addr {
	if l.quic != nil {
		return l.quic.Addr()
	}
	if l.udp != nil {
		return l.udp.Addr()
	}
	return l.tcp.Addr()
}

func (l *meshListener) Accept(ctx context.Context) (*meshConnection, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *meshListener) publish(c *meshConnection) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		c.CloseWithError(0, "mesh stopped")
		return
	}
	l.active.Store(c, c)
	l.mu.Unlock()
	select {
	case <-l.ctx.Done():
		c.CloseWithError(0, "mesh stopped")
		l.active.Delete(c)
	case l.incoming <- c:
	default:
		c.CloseWithError(1, "mesh admission queue full")
		l.active.Delete(c)
	}
}

// Admission and shutdown share a mutex, so no WaitGroup Add races Close/Wait.
func (l *meshListener) admit() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.wg.Add(1)
	return true
}

func (l *meshListener) acceptUDP() {
	defer l.wg.Done()
	admit := make(chan struct{}, 64)
	for {
		raw, err := l.udp.Accept()
		if err != nil {
			return
		}
		select {
		case admit <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		if !l.admit() {
			raw.Close()
			<-admit
			return
		}
		l.active.Store(raw, raw)
		go func() {
			defer l.wg.Done()
			defer func() { <-admit }()
			defer l.active.Delete(raw)
			auth, cancel := context.WithTimeout(l.ctx, 8*time.Second)
			defer cancel()
			c := raw.(*dtls.Conn)
			if c.HandshakeContext(auth) != nil {
				raw.Close()
				return
			}
			state, ok := c.ConnectionState()
			if !ok {
				raw.Close()
				return
			}
			var certs []*x509.Certificate
			for _, der := range state.PeerCertificates {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					raw.Close()
					return
				}
				certs = append(certs, cert)
			}
			if state.NegotiatedProtocol == meshProbeProtocol {
				conn := &meshConnection{connection: newUDPConnectionMode(c, l.stats, true, true), certs: certs, wire: "udp"}
				l.serveProbeConnection(conn)
				return
			}
			if !l.knownDialer(certs) {
				raw.Close()
				return
			}
			conn := newUDPConnectionMode(c, l.stats, true, true)
			// DTLS has already negotiated the mesh ALPN. The reliable SGU control
			// channel is enabled explicitly for certificate-authenticated mesh UDP.
			l.publish(&meshConnection{connection: conn, certs: certs, wire: "udp"})
		}()
	}
}

func (l *meshListener) knownDialer(certs []*x509.Certificate) bool {
	if len(certs) == 0 || len(certs[0].DNSNames) != 1 {
		return false
	}
	id := certs[0].DNSNames[0]
	for _, n := range l.config.accessMembers() {
		if n.ID == id && id != l.config.ID {
			return true
		}
	}
	return false
}

func (l *meshListener) serveReliable(w http.ResponseWriter, r *http.Request) {
	if !l.admit() {
		http.Error(w, "mesh stopped", 503)
		return
	}
	defer l.wg.Done()
	if r.URL.Path == "/mesh/probe" {
		l.serveProbeHTTP(w, r)
		return
	}
	if r.Method != "GET" || r.URL.Path != "/mesh" || r.URL.RawQuery != "" || r.TLS == nil || !l.knownDialer(r.TLS.PeerCertificates) {
		http.Error(w, "mesh node authentication required", 403)
		return
	}
	var raw net.Conn
	wire := "tcp"
	if websocket.IsWebSocketUpgrade(r) {
		found := false
		for _, p := range websocket.Subprotocols(r) {
			if p == meshProtocol {
				found = true
			}
		}
		if !found {
			http.Error(w, "mesh subprotocol required", 400)
			return
		}
		h := &wssBatchHijacker{ResponseWriter: w}
		u := websocket.Upgrader{Subprotocols: []string{meshProtocol}, HandshakeTimeout: 8 * time.Second, ReadBufferSize: reliableTLSBatchBytes + 14, WriteBufferSize: reliableBatchBytes}
		ws, err := u.Upgrade(h, r, nil)
		if err != nil {
			return
		}
		ws.SetReadLimit(8192)
		raw = &websocketConn{Conn: ws, batch: h.batch}
		wire = "wss"
	} else {
		if !strings.EqualFold(r.Header.Get("Upgrade"), meshProtocol) || !headerToken(r.Header.Get("Connection"), "upgrade") || r.ContentLength > 0 || len(r.TransferEncoding) > 0 || r.Header.Get("Origin") != "" {
			http.Error(w, "mesh upgrade required", 400)
			return
		}
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err = b.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + meshProtocol + "\r\n\r\n"); err == nil {
			err = b.Flush()
		}
		if err != nil {
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		raw = &bufferedConnection{Conn: c, reader: b.Reader}
	}
	c := newServerRecordConnection(raw)
	c.writeBatchBytes = reliableTLSBatchBytes
	conn := &meshConnection{connection: c, certs: r.TLS.PeerCertificates, wire: wire}
	l.publish(conn)
	select {
	case <-c.Context().Done():
	case <-l.ctx.Done():
	}
	c.CloseWithError(0, "mesh HTTP session ended")
	l.active.Delete(conn)
}

func (l *meshListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
		l.cancel()
		if l.quic != nil {
			l.quic.Close()
		}
		if l.udp != nil {
			l.udp.Close()
		}
		if l.http != nil {
			l.http.Close()
		}
		if l.tcp != nil {
			l.tcp.Close()
		}
		l.active.Range(func(k, v any) bool {
			switch c := v.(type) {
			case *meshConnection:
				c.CloseWithError(0, "mesh stopped")
			case net.Conn:
				c.Close()
			}
			l.active.Delete(k)
			return true
		})
		l.wg.Wait()
	})
	return nil
}

func dialMeshTransport(ctx context.Context, n MeshMember, endpoint string, base *tls.Config, stats *Stats) (*meshConnection, error) {
	return dialMeshTransportMode(ctx, n, endpoint, base, stats, false)
}
func dialMeshTransportMode(ctx context.Context, n MeshMember, endpoint string, base *tls.Config, stats *Stats, probe bool) (*meshConnection, error) {
	wire, address, err := meshEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	t := base.Clone()
	t.MinVersion = tls.VersionTLS13
	t.NextProtos = []string{meshProtocol}
	if probe {
		t.NextProtos = []string{meshProbeProtocol, meshProtocol}
	}
	t.ServerName = n.ID
	t.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || len(state.PeerCertificates[0].DNSNames) != 1 || state.PeerCertificates[0].DNSNames[0] != n.ID {
			return errors.New("mesh certificate identity mismatch")
		}
		return nil
	}
	if wire == "quic" {
		c, metrics, err := dialMeshQUIC(ctx, address, t)
		if err != nil {
			return nil, err
		}
		return &meshConnection{metrics: metrics, probe: c.ConnectionState().TLS.NegotiatedProtocol == meshProbeProtocol, connection: quicConnection{c}, certs: c.ConnectionState().TLS.PeerCertificates, wire: wire}, nil
	}
	if wire == "udp" {
		a, err := net.ResolveUDPAddr("udp4", address)
		if err != nil {
			return nil, err
		}
		socket, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return nil, err
		}
		_ = socket.SetReadBuffer(udpReceiveBuffer)
		options := []dtls.ClientOption{dtls.WithServerName(n.ID)}
		for _, o := range meshDTLSSecurity(t) {
			options = append(options, o)
		}
		if probe {
			options = append(options, dtls.WithSupportedProtocols(meshProbeProtocol, meshProtocol))
		}
		raw, err := dtls.ClientWithOptions(netctx.NewPacketReadBatch(socket, reliableBatchPackets, 8192), a, options...)
		if err != nil {
			socket.Close()
			return nil, err
		}
		if err = raw.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		state, _ := raw.ConnectionState()
		var certs []*x509.Certificate
		for _, der := range state.PeerCertificates {
			cert, e := x509.ParseCertificate(der)
			if e != nil {
				raw.Close()
				return nil, e
			}
			certs = append(certs, cert)
		}
		if len(certs) == 0 || len(certs[0].DNSNames) != 1 || certs[0].DNSNames[0] != n.ID {
			raw.Close()
			return nil, errors.New("mesh certificate identity mismatch")
		}
		return &meshConnection{probe: state.NegotiatedProtocol == meshProbeProtocol, connection: newUDPConnectionMode(raw, stats, true, true), certs: certs, wire: wire}, nil
	}
	c, err := dialReliable(ctx, Config{Address: address, Transport: wire, TLS: t}, true, meshProtocol, "/mesh")
	if err != nil {
		return nil, err
	}
	return &meshConnection{connection: c, wire: wire}, nil
}
