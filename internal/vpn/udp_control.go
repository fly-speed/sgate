package vpn

import (
	"encoding/binary"
	"io"
	"os"
	"sync"
	"time"
)

type udpReliableControl struct {
	incoming chan []byte
	acks     chan uint32
	received uint32 // owned by the datagram reader
	sendMu   sync.Mutex
	sent     uint32
}

func (c *udpConnection) deliverUDPControl() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case message := <-c.reliable.incoming:
			if message == nil {
				c.writer.Close()
				return
			}
			if _, err := c.writer.Write(message); err != nil {
				return
			}
		}
	}
}

func (c *udpConnection) receiveUDPControl(payload []byte) {
	if len(payload) <= 4 {
		return
	}
	control := c.reliable
	sequence := binary.BigEndian.Uint32(payload)
	if sequence == control.received+1 {
		select {
		case control.incoming <- append([]byte(nil), payload[4:]...):
			control.received = sequence
		default:
			return
		}
	}
	if sequence != 0 && sequence == control.received {
		_ = c.write(udpControlACK, payload[:4])
	}
}

func (c *udpConnection) writeUDPControl(message []byte) (int, error) {
	if len(message) == 0 {
		return 0, nil
	}
	control := c.reliable
	control.sendMu.Lock()
	defer control.sendMu.Unlock()
	// Keep retransmitting inside the caller's budget. The old fixed three
	// attempts stopped sending after 1.2s, so a two-second loss burst could
	// never recover even when the stream allowed six seconds to complete.
	c.writeMu.Lock()
	deadline := c.writeDeadline
	c.writeMu.Unlock()
	if deadline.IsZero() {
		deadline = time.Now().Add(2800 * time.Millisecond)
	}
	// This is a byte stream, not a message transport. Large signed mesh
	// advertisements must fit across existing reliable frames; retain the
	// send lock and one deadline for the whole Write, including all retries.
	written := 0
	for written < len(message) {
		length := min(len(message)-written, udpFrameMax-udpHeaderSize-4)
		control.sent++
		sequence := control.sent
		payload := make([]byte, 4+length)
		binary.BigEndian.PutUint32(payload, sequence)
		copy(payload[4:], message[written:written+length])
		if err := c.sendUDPControlFrame(sequence, payload, deadline); err != nil {
			return written, err
		}
		written += length
	}
	return written, nil
}

func (c *udpConnection) sendUDPControlFrame(sequence uint32, payload []byte, deadline time.Time) error {
	for interval := 400 * time.Millisecond; ; interval = min(2*interval, 1600*time.Millisecond) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return os.ErrDeadlineExceeded
		}
		if err := c.write(udpControl, payload); err != nil {
			return err
		}
		confirmed, err := c.waitUDPControlACK(sequence, min(interval, time.Until(deadline)))
		if err != nil {
			return err
		}
		if confirmed {
			return nil
		}
	}
}

func (c *udpConnection) waitUDPControlACK(sequence uint32, interval time.Duration) (bool, error) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return false, io.EOF
		case <-timer.C:
			return false, nil
		case ack := <-c.reliable.acks:
			if ack == sequence {
				return true, nil
			}
		}
	}
}
