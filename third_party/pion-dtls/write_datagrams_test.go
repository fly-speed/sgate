// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"bytes"
	"testing"
	"time"
)

func TestWriteDatagramsPreservesRecordsAndConcurrentNonces(t *testing.T) {
	client, server, err := pipeMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer server.Close()
	client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := client.WriteDatagrams(make([][]byte, 17)); err == nil {
		t.Fatal("oversized application batch accepted")
	}
	done := make(chan error, 2)
	go func() {
		for i := 0; i < 32; i += 4 {
			packets := make([][]byte, 4)
			for j := range packets {
				packets[j] = bytes.Repeat([]byte{byte(i + j)}, 1000)
			}
			if err := client.WriteDatagrams(packets); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() {
		for i := 32; i < 64; i++ {
			if _, err := client.Write(bytes.Repeat([]byte{byte(i)}, 1000)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	var seen [64]bool
	for i := 0; i < 64; i++ {
		p, err := server.ReadDatagram()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 1000 || p[0] >= 64 || seen[p[0]] || !bytes.Equal(p, bytes.Repeat(p[:1], 1000)) {
			t.Fatal("record changed, replayed or merged")
		}
		seen[p[0]] = true
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
