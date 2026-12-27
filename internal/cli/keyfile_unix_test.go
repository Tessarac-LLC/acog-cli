// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcessGroupsIncludeSupplementary(t *testing.T) {
	got := processGroups()
	gs, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	for _, g := range gs {
		found := false
		for _, h := range got {
			if h == uint32(g) {
				found = true
			}
		}
		if !found {
			t.Fatalf("supplementary group %d missing from %v (fsGroup is a supplementary group)", g, got)
		}
	}
}

// The check and the read use one descriptor: swapping the path between a
// private key file and a world-readable one never lets the world-readable
// key through (regression for reading by path twice).
func TestKeyFileSwapNeverReadsUncheckedFile(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good"), filepath.Join(dir, "bad")
	_ = os.WriteFile(good, []byte(strings.Repeat("g", 40)), 0o600)
	_ = os.WriteFile(bad, []byte(strings.Repeat("b", 40)), 0o600)
	_ = os.Chmod(bad, 0o644)
	link := filepath.Join(dir, "key")
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			target := good
			if i%2 == 1 {
				target = bad
			}
			tmp := link + ".tmp"
			_ = os.Remove(tmp)
			_ = os.Symlink(target, tmp)
			_ = os.Rename(tmp, link)
		}
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		b, err := readLocalKeyFile(link)
		if err == nil && strings.HasPrefix(string(b), "b") {
			close(stop)
			<-done
			t.Fatal("a world-readable key file was read after a private one was checked")
		}
	}
	close(stop)
	<-done
}
