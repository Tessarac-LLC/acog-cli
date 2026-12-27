// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package fsutil writes files the way credentials need: owner-only permissions
// and an atomic replace (temp file in the same directory, fsync, rename, fsync of
// the directory), so a crash leaves either the old file or the new one.
package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// EnsurePrivateDir creates dir (and parents) with 0700 and tightens an existing
// dir that is group- or world-accessible.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil // ACLs on the user profile already restrict it
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("tighten %s: %w", dir, err)
		}
	}
	return nil
}

// WriteFileAtomic writes data to path with perm via a synced temp file and rename.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := EnsurePrivateDir(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil && runtime.GOOS != "windows" {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return SyncDir(dir)
}

// SyncDir fsyncs a directory so a rename in it is durable (no-op on Windows).
func SyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// CheckPrivateFile refuses a file that other users can read or write
// (Unix only): a credential file with loose permissions may have been read.
func CheckPrivateFile(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has permissions %v; it must be readable by its owner only (chmod 600)", path, fi.Mode().Perm())
	}
	return nil
}
