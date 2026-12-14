package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/quic-go/quic-go"
)

// peerDataPipe carries complete IP records on negotiated data sockets.
// The QUIC control connection remains responsible for authorization and ICE.
type peerDataPipe struct {
	raw             net.Conn
	records         *recordConnection
	udp             *dtls.Conn
	ctx             context.Context
	cancel          context.CancelFunc
	once            sync.Once
	writeMu         sync.Mutex
	useRecords      bool
	udpBatchPackets int
	udpTxBatches    atomic.Uint64
	udpTxPackets    atomic.Uint64
}

func peerRecordPipe(c *recordConnection) *peerDataPipe {
	return &peerDataPipe{raw: c.raw, records: c, useRecords: true}
}
func peerDatagramPipe(c *dtls.Conn) *peerDataPipe {
	ctx, cancel := context.WithCancel(context.Background())
	return &peerDataPipe{raw: c, udp: c, ctx: ctx, cancel: cancel, udpBatchPackets: reliableBatchPackets}
}
func (p *peerDataPipe) Context() context.Context {
	if p.udp == nil {
		return p.records.Context()
	}
	return p.ctx
}
func (p *peerDataPipe) CloseWithError(code uint64, reason string) error {
	if p.udp == nil {
		return p.records.CloseWithError(quic.ApplicationErrorCode(code), reason)
	}
	p.once.Do(func() {
		p.cancel()
		p.udp.Close()
		if p.records != nil {
			p.records.CloseWithError(0, "peer data stopped")
		}
	})
	return nil
}
func (p *peerDataPipe) batchBytes() int {
	if p.useRecords {
		return p.records.batchBytes()
	}
	return p.udpBatchPackets * (1500 + 3)
}
func (p *peerDataPipe) sendIPs(packets [][]byte) error {
	if p.useRecords {
		p.raw.SetWriteDeadline(time.Now().Add(10 * time.Second))
		defer p.raw.SetWriteDeadline(time.Time{})
		return p.records.sendIPs(packets)
	}
	return p.sendUDPIPs(packets)
}

func (p *peerDataPipe) sendUDPIPs(packets [][]byte) error {
	if len(packets) > reliableBatchPackets {
		return io.ErrShortBuffer
	}
	var storage [reliableBatchPackets][1502]byte
	var payloads [reliableBatchPackets][]byte
	for i, packet := range packets {
		if len(packet) > 1500 {
			return io.ErrShortBuffer
		}
		storage[i][0] = 2
		storage[i][1] = 0
		copy(storage[i][2:], packet)
		payloads[i] = storage[i][:len(packet)+2]
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	p.udp.SetWriteDeadline(time.Now().Add(10 * time.Second))
	defer p.udp.SetWriteDeadline(time.Time{})

	err := p.udp.WriteDatagrams(payloads[:len(packets)])
	if err == nil && len(packets) > 0 {
		p.udpTxBatches.Add(1)
		p.udpTxPackets.Add(uint64(len(packets)))
	}
	return err
}
func (p *peerDataPipe) udpControl(reply bool) error {
	b := [1]byte{0}
	if reply {
		b[0] = 1
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	p.udp.SetWriteDeadline(time.Now().Add(2 * time.Second))
	defer p.udp.SetWriteDeadline(time.Time{})
	_, err := p.udp.Write(b[:])
	return err
}
func (p *peerDataPipe) setPacketHandler(ctx context.Context, handler func([][]byte) error) error {
	if p.udp == nil {
		return p.records.setPacketHandler(ctx, handler)
	}
	stop := context.AfterFunc(ctx, func() { p.CloseWithError(0, "peer data canceled") })
	defer stop()
	defer p.CloseWithError(0, "peer UDP data stopped")
	if p.records != nil {
		if err := p.records.setPacketHandler(ctx, handler); err != nil {
			return err
		}
		go func() {
			select {
			case <-p.ctx.Done():
			case <-p.records.Context().Done():
				p.CloseWithError(0, "peer TLS data stopped")
			}
		}()
	}
	go func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
				if p.udpControl(false) != nil {
					p.CloseWithError(0, "peer UDP keepalive failed")
					return
				}
			}
		}
	}()
	var storage [reliableBatchPackets][]byte
	var delivery [2 * reliableBatchPackets][]byte
	for {
		// Independent liveness detects a blocked data port even while ICE and the
		// QUIC control socket remain healthy. Failure closes this direct generation.
		p.udp.SetReadDeadline(time.Now().Add(5 * heartbeatInterval))
		data, readErr := p.udp.ReadDatagrams(storage[:0])
		if len(data) == 0 && readErr != nil {
			return readErr
		}
		var err error
		packets := delivery[:0]
		for _, b := range data {
			if len(b) == 1 {
				if b[0] == 0 {
					if err = p.udpControl(true); err != nil {
						return err
					}
				} else if b[0] != 1 {
					return errors.New("invalid peer UDP keepalive")
				}
				continue
			}
			if len(b) < 2 || b[0] != 2 || b[1] != 0 {
				return errors.New("invalid peer UDP record")
			}

			packets = append(packets, b)
		}
		if len(packets) > 0 {
			if err = handler(packets); err != nil {
				return err
			}
		}
		clear(storage[:])
		clear(delivery[:])
		if readErr != nil {
			return readErr
		}
	}
}
