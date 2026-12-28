// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFilesStore(t *testing.T) {
	f := Files{Dir: filepath.Join(t.TempDir(), "s")}
	if _, err := f.Get("p.refresh-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing item: %v", err)
	}
	if err := f.Set("p.refresh-token", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := f.Set("p.refresh-token", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if b, err := f.Get("p.refresh-token"); err != nil || string(b) != "v2" {
		t.Fatalf("%q %v", b, err)
	}
	for _, bad := range []string{"", "../x", "a/b", `a\b`, "c:x"} {
		if err := f.Set(bad, []byte("x")); err == nil {
			t.Fatalf("item %q accepted", bad)
		}
	}
	if runtime.GOOS != "windows" {
		p := filepath.Join(f.Dir, "p.refresh-token")
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
		_ = os.Chmod(p, 0o644)
		if _, err := f.Get("p.refresh-token"); err == nil {
			t.Fatal("world-readable secret accepted")
		}
	}
	if err := f.Delete("p.refresh-token"); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete("p.refresh-token"); err != nil {
		t.Fatal("deleting a missing item must succeed")
	}
	if f.Kind() != "file" || f.Location() == "" {
		t.Fatal("kind/location")
	}
}

func TestOpenModes(t *testing.T) {
	d := t.TempDir()
	if s, err := Open("file", d); err != nil || s.Kind() != "file" {
		t.Fatalf("%v %v", s, err)
	}
	if _, err := Open("bogus", d); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestKindsUseContractVocabulary(t *testing.T) {
	if (Keyring{}).Kind() != "keychain" || (Files{}).Kind() != "file" {
		t.Fatal("storage kinds must be the values keychain / file the gateway accepts")
	}
}
