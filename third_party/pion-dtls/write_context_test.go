// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pion/dtls/v3/internal/closer"
	"github.com/pion/transport/v5/deadline"
)

func TestWriteContextReuseAndDeadlineEpoch(t *testing.T) {
	c := &Conn{closed: closer.NewCloser()}
	defer c.closed.Close()
	d := deadline.New()
	d.Set(time.Now().Add(time.Hour))
	first, release := c.contextWithClose(d.Context())
	release()
	d.Set(time.Now().Add(2 * time.Hour))
	second, release := c.contextWithClose(d.Context())
	release()
	if first != second || first.Err() != nil {
		t.Fatal("moving deadline replaced or cancelled write context")
	}
	d.Set(time.Now().Add(-time.Second))
	select {
	case <-first.Done():
	case <-time.After(time.Second):
		t.Fatal("deadline did not cancel cached write")
	}
	if !errors.Is(first.Err(), context.DeadlineExceeded) {
		t.Fatalf("deadline cause: %v", first.Err())
	}
	d.Set(time.Now().Add(time.Hour))
	third, release := c.contextWithClose(d.Context())
	release()
	if third == first || third.Err() != nil {
		t.Fatal("expired context reused for a new epoch")
	}
	c.closed.Close()
	select {
	case <-third.Done():
	case <-time.After(time.Second):
		t.Fatal("close did not cancel cached write")
	}
	if !errors.Is(third.Err(), context.Canceled) {
		t.Fatalf("close cause: %v", third.Err())
	}
}

func BenchmarkWriteContextReuse(b *testing.B) {
	c := &Conn{closed: closer.NewCloser()}
	defer c.closed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.contextWithClose(ctx)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, release := c.contextWithClose(ctx)
		release()
	}
}
