package vpn

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
)

// The authenticated VPN protocol uses one control channel and packet records.
// QUIC maps packets to DATAGRAM fragments; TCP/WSS use reliable whole-IP records.
type controlChannel interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	CancelRead(quic.StreamErrorCode)
}
type connection interface {
	Context() context.Context
	RemoteAddr() net.Addr
	OpenStreamSync(context.Context) (controlChannel, error)
	AcceptStream(context.Context) (controlChannel, error)
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	supportsPackets() bool
	CloseWithError(quic.ApplicationErrorCode, string) error
}
type quicConnection struct{ *quic.Conn }

func (c quicConnection) supportsPackets() bool { return c.Conn.ConnectionState().SupportsDatagrams }

func (c quicConnection) OpenStreamSync(ctx context.Context) (controlChannel, error) {
	return c.Conn.OpenStreamSync(ctx)
}
func (c quicConnection) AcceptStream(ctx context.Context) (controlChannel, error) {
	return c.Conn.AcceptStream(ctx)
}

func dialConnection(ctx context.Context, c Config, direct ...bool) (connection, error) {
	if c.Transport == "udp" {
		return dialUDP(ctx, c, direct...)
	}
	if c.Transport == "" || c.Transport == "quic" {
		q, err := quic.DialAddr(ctx, c.Address, c.TLS, vpnQUICConfig(c.Stats))
		if err != nil {
			return nil, err
		}
		return quicConnection{q}, nil
	}
	return dialReliable(ctx, c, len(direct) > 0 && direct[0], Protocol, "/vpn")
}

func dialReliable(ctx context.Context, c Config, direct bool, protocol, path string) (connection, error) {
	tlsConfig := c.TLS.Clone()
	tlsConfig.NextProtos = []string{"http/1.1"}
	if c.Transport == "wss" {
		host := c.Host
		if host == "" {
			host = c.Address
		}
		// Match the original WebSocket dialer's SNI selection while dialing
		// the configured endpoint rather than the HTTP Host override.
		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = (&url.URL{Host: host}).Hostname()
		}
		var batch *tlsWriteBatchConn
		d := websocket.Dialer{ReadBufferSize: reliableTLSBatchBytes + 14, WriteBufferSize: reliableBatchBytes, Subprotocols: []string{protocol}, HandshakeTimeout: 10 * time.Second, Proxy: nil, NetDialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := (&tls.Dialer{Config: tlsConfig}).DialContext(ctx, "tcp", c.Address)
			if err != nil {
				return nil, err
			}
			batch = &tlsWriteBatchConn{Conn: raw}
			return batch, nil
		}}
		ws, response, err := d.DialContext(ctx, "wss://"+host+path, nil)
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		if err != nil {
			return nil, err
		}
		if ws.Subprotocol() != protocol {
			ws.Close()
			return nil, errors.New("VPN WSS subprotocol was not negotiated")
		}
		ws.SetReadLimit(8192)
		records := newRecordConnectionMode(&websocketConn{Conn: ws, batch: batch}, direct)
		records.writeBatchBytes = reliableTLSBatchBytes
		return records, nil
	}
	raw, err := (&tls.Dialer{Config: tlsConfig}).DialContext(ctx, "tcp", c.Address)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			raw.Close()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	raw.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	host := c.Host
	if host == "" {
		host = c.Address
	}
	request, err := http.NewRequest("GET", "https://"+host+path, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", protocol)
	if err = request.Write(raw); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(raw)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusSwitchingProtocols || response.Header.Get("Upgrade") != protocol {
		response.Body.Close()
		return nil, fmt.Errorf("VPN TCP upgrade rejected: HTTP %d", response.StatusCode)
	}
	raw.SetDeadline(time.Time{})
	ok = true
	records := newRecordConnectionMode(&bufferedConnection{Conn: raw, reader: reader}, direct)
	records.writeBatchBytes = reliableTLSBatchBytes
	return records, nil
}

type bufferedConnection struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConnection) Read(p []byte) (int, error) { return c.reader.Read(p) }

type websocketConn struct {
	*websocket.Conn
	reader        io.Reader
	batch         *tlsWriteBatchConn
	writeDeadline atomic.Int64
}

func (c *websocketConn) Read(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if c.reader == nil {
			kind, r, err := c.NextReader()
			if err != nil {
				return total, err
			}
			if kind != websocket.BinaryMessage {
				return total, errors.New("VPN WSS requires binary messages")
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		total += n
		p = p[n:]
		if err == io.EOF {
			c.reader = nil
			if total == 0 {
				continue
			}
			err = nil
		}
		if err != nil {
			return total, err
		}
		// Span only complete frames already buffered by gorilla. A missing header,
		// fragmented message, control frame or partial payload returns immediately.
		if len(p) > 0 && c.BufferedBinaryMessage() {
			c.reader = nil
			continue
		}
		return total, nil
	}
	return total, nil
}

func (c *websocketConn) Write(p []byte) (int, error) {
	deadline := time.Time{}
	if n := c.writeDeadline.Load(); n != 0 {
		deadline = time.Unix(0, n)
	}
	c.Conn.SetWriteDeadline(deadline)
	if c.batch == nil {
		if e := c.WriteMessage(websocket.BinaryMessage, p); e != nil {
			return 0, e
		}
		return len(p), nil
	}
	c.batch.begin()
	total := len(p)
	for len(p) > 0 {
		n := reliableMessageChunk(p)
		if err := c.WriteMessage(websocket.BinaryMessage, p[:n]); err != nil {
			c.batch.end(true)
			return 0, err
		}
		p = p[n:]
	}
	if err := c.batch.end(false); err != nil {
		return 0, err
	}
	return total, nil
}
func (c *websocketConn) SetDeadline(t time.Time) error {
	if e := c.SetReadDeadline(t); e != nil {
		return e
	}
	return c.SetWriteDeadline(t)
}
func (c *websocketConn) SetWriteDeadline(t time.Time) error {
	n := int64(0)
	if !t.IsZero() {
		n = t.UnixNano()
	}
	c.writeDeadline.Store(n)
	return c.UnderlyingConn().SetWriteDeadline(t)
}
func (c *websocketConn) LocalAddr() net.Addr  { return c.UnderlyingConn().LocalAddr() }
func (c *websocketConn) RemoteAddr() net.Addr { return c.UnderlyingConn().RemoteAddr() }

// Old WSS peers limit each binary message to 8192 bytes. Batches contain
// ordinary v1 records and never require a new record type or negotiation.
const reliableBatchBytes = 8192
const reliableBatchPackets = 16
const reliableTLSBatchBytes = 16384 - 2*14

// Keep ordinary records whole where possible, while honoring old WSS limits.
func reliableMessageChunk(p []byte) int {
	n := 0
	for len(p)-n >= 3 {
		size := 3 + int(binary.BigEndian.Uint16(p[n+1:n+3]))
		if size > len(p)-n || n+size > reliableBatchBytes {
			break
		}
		n += size
	}
	if n == 0 {
		return min(len(p), reliableBatchBytes)
	}
	return n
}

const recordControl = 1
const recordPacket = 2
const recordFIN = 3
const recordClose = 4
const recordPing = 5
const recordIP = 6

type recordConnection struct {
	bulkLossy       atomic.Bool
	bulkReceived    atomic.Bool
	bulkRetired     atomic.Int64
	bulkProven      atomic.Bool
	bulkFast        atomic.Bool
	raw             net.Conn
	ctx             context.Context
	cancel          context.CancelFunc
	reader, writer  net.Conn
	control         *recordControlChannel
	packets         chan []byte
	packetHandler   chan func([][]byte) error
	handlerOnce     sync.Once
	handlerErr      error
	writeMu         sync.Mutex
	writeBatchBytes int
	writeBuffer     []byte // protected by writeMu; contains only synchronous writes
	once            sync.Once
	errMu           sync.Mutex
	err             error
	done            chan struct{}
	pingDone        chan struct{}
	closing         atomic.Bool
}

func newRecordConnection(raw net.Conn) *recordConnection {
	return newRecordConnectionMode(raw, false)
}
func newServerRecordConnection(raw net.Conn) *recordConnection {
	return newRecordConnectionMode(raw, true)
}
func newRecordConnectionMode(raw net.Conn, direct bool) *recordConnection {
	ctx, cancel := context.WithCancel(context.Background())
	r, w := net.Pipe()
	c := &recordConnection{raw: raw, ctx: ctx, cancel: cancel, reader: r, writer: w, packets: make(chan []byte, 64), done: make(chan struct{}), pingDone: make(chan struct{})}
	if direct {
		c.packetHandler = make(chan func([][]byte) error, 1)
	}
	c.control = &recordControlChannel{c: c}
	go c.readRecords()
	go c.keepAlive()
	return c
}
func (c *recordConnection) Context() context.Context { return c.ctx }
func (c *recordConnection) RemoteAddr() net.Addr     { return c.raw.RemoteAddr() }
func (c *recordConnection) supportsPackets() bool {
	return true
}
func (c *recordConnection) OpenStreamSync(ctx context.Context) (controlChannel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.control, nil
}
func (c *recordConnection) AcceptStream(ctx context.Context) (controlChannel, error) {
	return c.OpenStreamSync(ctx)
}
func (c *recordConnection) failure() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.err != nil {
		return c.err
	}
	return io.EOF
}
func (c *recordConnection) finish(err error) {
	c.once.Do(func() {
		c.errMu.Lock()
		c.err = err
		c.errMu.Unlock()
		c.cancel()
		c.raw.Close()
		c.reader.Close()
		c.writer.Close()
	})
}
func (c *recordConnection) write(kind byte, p []byte) error {
	if len(p) > 8192 {
		return errors.New("VPN record too large")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctx.Err() != nil {
		return c.failure()
	}
	c.writeBuffer = appendRecord(c.writeBuffer[:0], kind, p)
	return c.writeLocked(c.writeBuffer)
}
func appendRecord(dst []byte, kind byte, p []byte) []byte {
	dst = append(dst, kind, byte(len(p)>>8), byte(len(p)))
	return append(dst, p...)
}

// The caller holds writeMu through the complete synchronous write, so control,
// keepalive and close records cannot interleave with a partial data batch.
func (c *recordConnection) writeLocked(data []byte) error {
	for len(data) > 0 {
		n, err := c.raw.Write(data)
		if err != nil {
			c.finish(err)
			return err
		}
		if n == 0 {
			c.finish(io.ErrNoProgress)
			return io.ErrNoProgress
		}
		data = data[n:]
	}
	return nil
}
func (c *recordConnection) batchBytes() int {
	if c.writeBatchBytes > 0 {
		return c.writeBatchBytes
	}
	return reliableBatchBytes
}
func (c *recordConnection) sendIPs(packets [][]byte) error {
	total := 0
	for _, p := range packets {
		if len(p) < 20 || len(p) > 1500 {
			return errors.New("invalid VPN IP record length")
		}
		total += 3 + len(p)
	}
	if total > c.batchBytes() {
		return errors.New("VPN IP batch too large")
	}
	if total == 0 {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctx.Err() != nil {
		return c.failure()
	}
	if cap(c.writeBuffer) < total {
		c.writeBuffer = make([]byte, 0, total)
	}
	data := c.writeBuffer[:0]
	for _, p := range packets {
		data = appendRecord(data, recordIP, p)
	}
	c.writeBuffer = data
	return c.writeLocked(data)
}

func (c *recordConnection) SendDatagram(p []byte) error { return c.write(recordPacket, p) }

// Reliable transports carry one whole IP packet, avoiding UDP fragment expiry
// during TCP loss recovery. The peer validates IP addresses and the configured MTU.
func (c *recordConnection) sendIP(p []byte) error { return c.write(recordIP, p) }
func (c *recordConnection) setPacketHandler(ctx context.Context, handler func([][]byte) error) error {
	c.handlerOnce.Do(func() {
		select {
		case c.packetHandler <- handler:
		case <-ctx.Done():
			c.handlerErr = ctx.Err()
		case <-c.ctx.Done():
			c.handlerErr = c.failure()
		}
	})
	return c.handlerErr
}

func (c *recordConnection) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	// Probes and other single-record consumers retain independent packet ownership.
	// Install this fallback lazily; normal authenticated server peers install the
	// synchronous callback instead and never enter this copying path.
	if c.packetHandler != nil {
		if err := c.setPacketHandler(ctx, func(batch [][]byte) error {
			for _, p := range batch {
				copyOfPacket := append([]byte(nil), p...)
				select {
				case c.packets <- copyOfPacket:
				case <-c.ctx.Done():
					return c.failure()
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	select {
	case p := <-c.packets:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, c.failure()
	}
}

// receiveDatagrams drains only records already decoded by the reader. It
// adds no batching delay and retains the single-record API for older callers.
func (c *recordConnection) receiveDatagrams(ctx context.Context, dst [][]byte) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	packet, err := c.ReceiveDatagram(ctx)
	if err != nil {
		return nil, err
	}
	dst = append(dst, packet)
	for len(dst) < cap(dst) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case packet := <-c.packets:
			dst = append(dst, packet)
		default:
			return dst, nil
		}
	}
	return dst, nil
}
func (c *recordConnection) CloseWithError(code quic.ApplicationErrorCode, reason string) error {
	c.closing.Store(true)
	timer := time.AfterFunc(100*time.Millisecond, func() { c.finish(io.EOF) })
	defer timer.Stop()
	// Bound a close behind any blocked data write; shutdown must release workers.
	c.raw.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	p := make([]byte, 8)
	binary.BigEndian.PutUint64(p, uint64(code))
	if len(reason) > 256 {
		reason = reason[:256]
	}
	p = append(p, reason...)
	c.write(recordClose, p)
	c.finish(io.EOF)
	<-c.done
	<-c.pingDone
	return nil
}
func (c *recordConnection) readRecords() {
	defer close(c.done)
	defer c.finish(io.EOF)
	readBytes := reliableBatchBytes
	if c.packetHandler != nil {
		// WSS still limits each frame to 8192 bytes; complete frames already in
		// one TLS read can supply the same bounded GRO batch as a TCP stream.
		readBytes = reliableTLSBatchBytes
	}
	reader := bufio.NewReaderSize(c.raw, readBytes)
	var h [3]byte
	var pending [reliableBatchPackets][]byte
	// Direct server delivery is synchronous. Reuse this workspace only after
	// the callback has finished policy checks, TUN writes and copying to queues.
	var ipBuffers [reliableBatchPackets][1502]byte
	var handler func([][]byte) error
	count := 0
	flush := func() bool {
		if count == 0 {
			return true
		}
		if c.packetHandler != nil {
			if handler == nil {
				select {
				case handler = <-c.packetHandler:
				case <-c.ctx.Done():
					return false
				}
			}
			err := handler(pending[:count])
			clear(pending[:count])
			count = 0
			if err != nil {
				c.finish(err)
				return false
			}
			return true
		}
		for i := 0; i < count; i++ {
			select {
			case c.packets <- pending[i]:
				pending[i] = nil
			case <-c.ctx.Done():
				return false
			}
		}
		count = 0
		return true
	}
	for {
		// Decode the complete records already in memory before waking the
		// consumer. Flush before any potentially blocking read, so a partial
		// next record or a quiet connection never delays an existing packet.
		if count > 0 {
			complete := false
			if reader.Buffered() >= 3 {
				header, _ := reader.Peek(3)
				complete = reader.Buffered() >= 3+int(binary.BigEndian.Uint16(header[1:]))
			}
			if count == len(pending) || !complete {
				if !flush() {
					return
				}
			}
		}
		if c.packetHandler != nil {
			header, err := reader.Peek(3)
			if err != nil {
				if err == io.EOF && len(header) > 0 {
					err = io.ErrUnexpectedEOF
				}
				c.finish(err)
				return
			}
			n := int(binary.BigEndian.Uint16(header[1:]))
			if header[0] == recordIP && n >= 20 && n <= 1500 && reader.Buffered() >= 3+n {
				full, _ := reader.Peek(3 + n)
				// Reuse consumed record length bytes for the internal IP prefix. Flush
				// every view before a read can compact the buffer, and cap each view so
				// an append cannot overwrite the next record.
				packet := full[1 : 3+n : 3+n]
				packet[0], packet[1] = 2, 0
				reader.Discard(3 + n)
				pending[count] = packet
				count++
				continue
			}
		}
		if _, err := io.ReadFull(reader, h[:]); err != nil {
			c.finish(err)
			return
		}
		kind := h[0]
		n := int(binary.BigEndian.Uint16(h[1:]))
		if n > 8192 || (kind == recordPacket && (n == 0 || n > fragmentPayload+headerSize)) || (kind == recordControl && n > 4100) || (kind == recordIP && (n < 20 || n > 1500)) {
			c.finish(errors.New("invalid VPN record length"))
			return
		}
		// Reserve the internal prefix up front; read IP bytes directly into
		// their final buffer instead of copying the complete packet again.
		prefix := 0
		if kind == recordIP {
			prefix = 2
		}
		var p []byte
		if c.packetHandler != nil && kind == recordIP {
			p = ipBuffers[count][:prefix+n]
		} else {
			p = make([]byte, prefix+n)
		}
		if prefix != 0 {
			p[0], p[1] = 2, 0
		}
		if _, err := io.ReadFull(reader, p[prefix:]); err != nil {
			c.finish(err)
			return
		}
		if kind != recordIP && kind != recordPacket {
			if !flush() {
				return
			}
		}
		switch kind {
		case recordControl:
			if _, err := c.writer.Write(p); err != nil {
				return
			}
		case recordIP, recordPacket:
			pending[count] = p
			count++
		case recordPing:
			if n != 0 {
				return
			}
		case recordFIN:
			if n != 0 {
				return
			}
			c.writer.Close()
		case recordClose:
			if n < 8 || n > 264 {
				return
			}
			c.finish(&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(binary.BigEndian.Uint64(p[:8])), ErrorMessage: string(p[8:])})
			return
		default:
			c.finish(errors.New("invalid VPN record type"))
			return
		}
	}
}

type recordControlChannel struct{ c *recordConnection }

func (s *recordControlChannel) SetWriteDeadline(t time.Time) error {
	return s.c.raw.SetWriteDeadline(t)
}

func (s *recordControlChannel) Read(p []byte) (int, error) {
	n, err := s.c.reader.Read(p)
	if err != nil && s.c.ctx.Err() != nil {
		return n, s.c.failure()
	}
	return n, err
}
func (s *recordControlChannel) Write(p []byte) (int, error) {
	if err := s.c.write(recordControl, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (s *recordControlChannel) Close() error { return s.c.write(recordFIN, nil) }
func (s *recordControlChannel) SetReadDeadline(t time.Time) error {
	return s.c.reader.SetReadDeadline(t)
}
func (s *recordControlChannel) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	if s.c.closing.Load() {
		return io.EOF
	}
	return s.c.raw.SetWriteDeadline(t)
}
func (s *recordControlChannel) CancelRead(quic.StreamErrorCode) { s.c.reader.Close() }

func (c *recordConnection) keepAlive() {
	defer close(c.pingDone)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			if c.write(recordPing, nil) != nil {
				return
			}
		}
	}
}
