// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestReadDatagramOwnsAuthenticatedRecordAcrossReads(t *testing.T) {
	client, server, err := pipeMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer server.Close()
	client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 64; i++ {
			if _, err := client.Write(bytes.Repeat([]byte{byte(i)}, 1000)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	held, err := server.ReadDatagram()
	if err != nil {
		t.Fatal(err)
	}
	if cap(held) != len(held) {
		t.Fatal("record view can overwrite unrelated storage")
	}
	for i := 1; i < 64; i++ {
		if i&1 == 0 {
			var b [1200]byte
			n, err := server.Read(b[:])
			if err != nil || !bytes.Equal(b[:n], bytes.Repeat([]byte{byte(i)}, 1000)) {
				t.Fatalf("Read %d: %v", i, err)
			}
		} else {
			p, err := server.ReadDatagram()
			if err != nil || !bytes.Equal(p, bytes.Repeat([]byte{byte(i)}, 1000)) {
				t.Fatalf("ReadDatagram %d: %v", i, err)
			}
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(held, make([]byte, 1000)) {
		t.Fatal("later decryptions changed an owned record")
	}
	server.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := server.ReadDatagram(); err == nil {
		t.Fatal("expired deadline ignored")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatalf("deadline error: %v", err)
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	go func() { _, err := client.Write([]byte{42}); done <- err }()
	p, err := server.ReadDatagram()
	if err != nil || !bytes.Equal(p, []byte{42}) {
		t.Fatalf("deadline restore: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestReadDatagramsBoundOwnershipQuietAndDeadline(t *testing.T) {
	client, server, err := pipeMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer server.Close()
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 33; i++ {
			if _, err := client.Write([]byte{byte(i), 42}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	var storage [32][]byte
	var held []byte
	for at := 0; at < 33; {
		batch, err := server.ReadDatagrams(storage[:0])
		if err != nil || len(batch) == 0 || len(batch) > 16 {
			t.Fatalf("batch %d: %d %v", at, len(batch), err)
		}
		for _, p := range batch {
			if len(p) != 2 || cap(p) != 2 || p[0] != byte(at) || p[1] != 42 {
				t.Fatalf("record %d: %v", at, p)
			}
			if at == 0 {
				held = p
			}
			at++
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(held, []byte{0, 42}) {
		t.Fatal("record storage reused")
	}
	go func() { _, err := client.Write([]byte{99}); done <- err }()
	batch, err := server.ReadDatagrams(storage[:0])
	if err != nil || len(batch) != 1 || batch[0][0] != 99 {
		t.Fatalf("quiet read: %v %v", batch, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := server.ReadDatagrams(storage[:0]); err == nil {
		t.Fatal("deadline ignored")
	}
	if _, err := server.ReadDatagrams(nil); err == nil {
		t.Fatal("empty storage accepted")
	}
}

func TestReadDatagramsKeepsAuthenticatedPrefixBeforeRemoteClose(t *testing.T) {
	client, server, err := pipeMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer server.Close()
	for i := 0; i < 8; i++ {
		if _, err := client.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-server.closed.Done():
	case <-time.After(time.Second):
		t.Fatal("remote close not received")
	}
	var storage [16][]byte
	batch, _ := server.ReadDatagrams(storage[:0])
	if len(batch) != 8 {
		t.Fatalf("remote close truncated authenticated prefix: %d", len(batch))
	}
	for i, p := range batch {
		if !bytes.Equal(p, []byte{byte(i)}) {
			t.Fatalf("record %d: %v", i, p)
		}
	}
}
