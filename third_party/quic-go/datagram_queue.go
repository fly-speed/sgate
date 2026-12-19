package quic

import (
	"context"
	"sync"

	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/utils/ringbuffer"
	"github.com/quic-go/quic-go/internal/wire"
)

const (
	maxDatagramSendQueueLen = 32
	maxDatagramRcvQueueLen  = 128
)

type datagramQueue struct {
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sendWait  *sync.Cond // created only when the queue first fills

	rcvMx       sync.Mutex
	dispatchMu  sync.Mutex // unregister waits for an in-flight hook
	tryDispatch func([]byte) bool
	readers     int // includes readers between unlock and select
	rcvQueue    [][]byte
	rcvd        chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	h.sendMx.Lock()

	for h.sendQueue.Len() >= maxDatagramSendQueueLen {
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return h.closeErr
		default:
		}
		if h.sendWait == nil {
			h.sendWait = sync.NewCond(&h.sendMx)
		}
		h.sendWait.Wait()
	}
	if h.closeErr != nil {
		h.sendMx.Unlock()
		return h.closeErr
	}
	h.sendQueue.PushBack(f)
	h.sendMx.Unlock()
	h.hasData()
	return nil
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() { h.popAndPeek() }

// The packet packer is the only consumer. Inspect the next frame under
// the same lock as Pop, including when the last frame drains the queue.
func (h *datagramQueue) popAndPeek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	if h.sendWait != nil {
		h.sendWait.Signal()
	}
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

// HandleDatagramFrame consumes an independently owned payload.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	h.dispatchDatagram(f.Data, false)
}

func (h *datagramQueue) dispatchDatagram(data []byte, borrowed bool) {
	var queued bool
	h.rcvMx.Lock()
	// Only the connection loop produces frames. Leave the queue unlocked
	// during a bounded handoff. A rejected frame is still the next enqueue.
	if hook := h.tryDispatch; hook != nil && h.readers == 1 && len(h.rcvQueue) == 0 {
		h.dispatchMu.Lock()
		h.rcvMx.Unlock()
		accepted := hook(data)
		h.dispatchMu.Unlock()
		if accepted {
			return
		}
		h.rcvMx.Lock()
	}
	if len(h.rcvQueue) < maxDatagramRcvQueueLen {
		if borrowed {
			data = append([]byte{}, data...)
		}
		h.rcvQueue = append(h.rcvQueue, data)
		queued = true
		h.notifyReaderLocked()
	}
	h.rcvMx.Unlock()
	if !queued && h.logger.Debug() {
		h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(data))
	}
}

// No notification token is needed when the next reader can take data
// immediately. A partial drain hands any remainder to another waiter.
func (h *datagramQueue) notifyReaderLocked() {
	if h.readers > 0 {
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
}

func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	var one [1][]byte
	_, err := h.ReceiveBatch(ctx, one[:])
	return one[0], err
}

func (h *datagramQueue) CloseWithError(e error) {
	h.sendMx.Lock()
	h.closeErr = e
	close(h.closed)
	if h.sendWait != nil {
		h.sendWait.Broadcast()
	}
	h.sendMx.Unlock()
}

// consume releases payload references but reuses the backing array on
// the common full drain. Caller holds rcvMx.
func (h *datagramQueue) consume(n int) {
	clear(h.rcvQueue[:n])
	if n == len(h.rcvQueue) {
		h.rcvQueue = h.rcvQueue[:0]
		return
	}
	h.rcvQueue = h.rcvQueue[n:]
}

// ReceiveBatch waits only for the first packet. Never probe an empty
// queue using a canceled context. Hand off to another reader on a prefix.
func (h *datagramQueue) ReceiveBatch(ctx context.Context, dst [][]byte) (int, error) {
	h.rcvMx.Lock()
	for len(h.rcvQueue) == 0 {
		h.readers++
		h.rcvMx.Unlock()
		var err error
		var stopped bool
		select {
		case <-h.rcvd:
		case <-h.closed:
			stopped = true
			err = h.closeErr
		case <-ctx.Done():
			err = ctx.Err()
		}
		h.rcvMx.Lock()
		h.readers--
		if stopped || err != nil {
			h.rcvMx.Unlock()
			return 0, err
		}
	}
	n := copy(dst, h.rcvQueue)
	h.consume(n)
	if len(h.rcvQueue) > 0 {
		h.notifyReaderLocked()
	}
	h.rcvMx.Unlock()
	return n, nil
}
