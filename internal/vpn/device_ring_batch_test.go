package vpn

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// Models the public allocation-order contract and publication frontier, not
// Wintun's private ring layout or synchronization implementation.
type testSendRing struct {
	allocations   [][]byte
	committed     map[*byte]bool
	next          int
	publications  [][]byte
	notifications int
	failAt        int
	failure       error
}

func (r *testSendRing) AllocateSendPacket(n int) ([]byte, error) {
	if r.failure != nil && len(r.allocations) == r.failAt {
		return nil, r.failure
	}
	p := make([]byte, n)
	r.allocations = append(r.allocations, p)
	return p, nil
}
func (r *testSendRing) SendPacket(p []byte) {
	if r.committed == nil {
		r.committed = make(map[*byte]bool)
	}
	r.committed[&p[0]] = true
	advanced := false
	for r.next < len(r.allocations) && r.committed[&r.allocations[r.next][0]] {
		r.publications = append(r.publications, bytes.Clone(r.allocations[r.next]))
		r.next++
		advanced = true
	}
	if advanced {
		r.notifications++
	}
}
func TestSendRingBatchPublishesOrderedBorrowedPacketsTogether(t *testing.T) {
	r := new(testSendRing)
	var packets [][]byte
	for i := range 37 {
		packets = append(packets, bytes.Repeat([]byte{byte(i)}, 60+i))
	}
	n, err := writeSendRingPackets(r, packets)
	if err != nil || n != 37 || len(r.publications) != 37 {
		t.Fatal(n, err, len(r.publications))
	}
	if r.notifications != 3 {
		t.Fatal("batch publication lost", r.notifications)
	}
	for i, p := range packets {
		if !bytes.Equal(r.publications[i], p) {
			t.Fatal("packet reordered", i)
		}
	}
	packets[0][0] = 255
	if r.publications[0][0] != 0 {
		t.Fatal("borrowed input retained")
	}
}
func TestSendRingAllocationFailureReleasesAcceptedPrefix(t *testing.T) {
	want := errors.New("ring full")
	r := &testSendRing{failAt: 3, failure: want}
	packets := [][]byte{{1}, {2}, {3}, {4}, {5}}
	n, err := writeSendRingPackets(r, packets)
	if n != 3 || !errors.Is(err, want) || r.next != 3 || r.notifications != 1 {
		t.Fatal("ring reservation leaked", n, err, r.next)
	}
	r.failure = nil
	n, err = writeSendRingPackets(r, packets[3:])
	if n != 2 || err != nil || r.next != 5 {
		t.Fatal("ring did not resume", n, err)
	}
	for i, p := range r.publications {
		if p[0] != byte(i+1) {
			t.Fatal("prefix replayed or reordered")
		}
	}
}
func TestSendRingRejectsInvalidBatchBeforeReserving(t *testing.T) {
	for _, p := range [][]byte{nil, make([]byte, 65536)} {
		r := new(testSendRing)
		if n, err := writeSendRingPackets(r, [][]byte{{1}, p}); n != 0 || !errors.Is(err, io.ErrShortWrite) || len(r.allocations) != 0 {
			t.Fatal("invalid batch reserved memory", n, err)
		}
	}
}
