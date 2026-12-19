package quic

import (
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"testing"
	"time"
)

func TestHandoffRemovalWaits(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	q.readers = 1
	c := Conn{datagramQueue: q}
	started, release, done, removed := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.SetDatagramHandoff(func([]byte) bool {
		if !q.rcvMx.TryLock() {
			t.Error("queue lock held")
		} else {
			q.rcvMx.Unlock()
		}
		close(started)
		<-release
		return false
	})
	go func() { q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{1}}); close(done) }()
	<-started
	go func() { c.SetDatagramHandoff(nil); close(removed) }()
	select {
	case <-removed:
		t.Error("removed active hook")
	case <-time.After(5 * time.Millisecond):
	}
	close(release)
	<-done
	<-removed
	if len(q.rcvQueue) != 1 {
		t.Fatal("lost rejected packet")
	}
}
