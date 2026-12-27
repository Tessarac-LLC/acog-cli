// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package lock is an OS advisory file lock (flock on Unix, LockFileEx on
// Windows) with a bounded wait. One refresher per profile holds it around
// read-refresh-write; waiters give up after the deadline and read
// the shared cache instead.
package lock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/fsutil"
)

// ErrTimeout means the lock was not acquired before the deadline.
var ErrTimeout = errors.New("timed out waiting for the profile lock")

// Lock is a held lock.
type Lock struct{ f *os.File }

// Acquire takes an exclusive lock on path, polling until ctx is done. The lock
// is released when the process exits, even on a crash.
func Acquire(ctx context.Context, path string) (*Lock, error) {
	if err := fsutil.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	delay := 10 * time.Millisecond
	for {
		ok, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		if ok {
			return &Lock{f: f}, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ErrTimeout
		case <-time.After(delay):
		}
		if delay < 200*time.Millisecond {
			delay *= 2
		}
	}
}

// Release drops the lock.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	_ = unlock(l.f)
	err := l.f.Close()
	l.f = nil
	return err
}
