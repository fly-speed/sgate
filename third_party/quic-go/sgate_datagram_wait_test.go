package quic

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

func TestDatagramQueueBurstWaiters(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	const n = 16
	for i := 0; i < n; i++ {
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
	}
	if len(q.rcvd) != 0 {
		t.Fatal("notification without waiter")
	}
	for round := 0; round < 2; round++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result := make(chan []byte, n)
		for i := 0; i < n; i++ {
			go func() { b, _ := q.Receive(ctx); result <- b }()
		}
		if round == 1 {
			for i := 0; i < n; i++ {
				q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{byte(i)}})
			}
		}
		var seen [n]bool
		for i := 0; i < n; i++ {
			select {
			case b := <-result:
				if len(b) != 1 || seen[b[0]] {
					t.Fatal("invalid or duplicate", b)
				}
				seen[b[0]] = true
			case <-ctx.Done():
				t.Fatal("stalled readers")
			}
		}
	}
	for i := 0; i < maxDatagramSendQueueLen; i++ {
		if err := q.Add(new(wire.DatagramFrame)); err != nil {
			t.Fatal(err)
		}
	}
	result := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { result <- q.Add(new(wire.DatagramFrame)) }()
	}
	for i := 0; i < n/2; i++ {
		q.Pop()
	}
	stop := errors.New("stop")
	for i := 0; i < n; i++ {
		if i == n/2 {
			q.CloseWithError(stop)
		}
		select {
		case err := <-result:
			if (i < n/2 && err != nil) || (i >= n/2 && err != stop) {
				t.Fatal("unexpected result", err)
			}
		case <-time.After(time.Second):
			t.Fatal("stalled writer")
		}
	}
}
