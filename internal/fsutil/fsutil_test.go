// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrivateDirAndAtomicWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes do not apply")
	}
	d := filepath.Join(t.TempDir(), "d")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "f")
	if err := WriteFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(d)
	fi, _ := os.Stat(p)
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("dir %v file %v", di.Mode().Perm(), fi.Mode().Perm())
	}
	if err := WriteFileAtomic(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatal("not replaced")
	}
	ents, _ := os.ReadDir(d)
	if len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
	_ = os.Chmod(p, 0o640)
	if CheckPrivateFile(p) == nil {
		t.Fatal("group-readable file passed the check")
	}
}
