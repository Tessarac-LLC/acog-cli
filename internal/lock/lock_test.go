// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package lock

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestExclusiveWithBoundedWait(t *testing.T) {
	p := filepath.Join(t.TempDir(), "locks", "p.lock")
	a, err := Acquire(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, err = Acquire(ctx, p)
	cancel()
	if !errors.Is(err, ErrTimeout) || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("second holder: %v after %s", err, time.Since(start))
	}
	got := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		b, err := Acquire(ctx, p)
		if err == nil {
			_ = b.Release()
		}
		got <- err
	}()
	time.Sleep(100 * time.Millisecond)
	_ = a.Release()
	if err := <-got; err != nil {
		t.Fatalf("waiter did not get the lock after release: %v", err)
	}
	if err := (*Lock)(nil).Release(); err != nil {
		t.Fatal(err)
	}
}
