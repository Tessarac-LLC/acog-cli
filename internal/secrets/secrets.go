// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package secrets stores the helper's long-lived secrets: the developer sign-in
// refresh token, the DPoP device key, and the proxy's local key.
//
// The default store is the OS credential store (macOS login keychain, the
// freedesktop Secret Service on Linux, Windows Credential Manager). Where none
// is reachable (a headless Linux host with no D-Bus session) the helper falls
// back to owner-only files and says so: the storage location is reported, never
// silently downgraded (storage is reported, not enforced).
//
// Hardware-backed keys (Secure Enclave, TPM) are not used: on macOS a Secure
// Enclave key needs a code-signed binary with a keychain-access-group
// entitlement, which a cross-compiled CLI does not have, and TPM access needs
// platform-specific code that cannot be tested in this repository's CI. The
// key is a software P-256 key held in the OS store. See README "Key storage".
package secrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/Tessarac-LLC/acog-cli/internal/fsutil"
)

// ErrNotFound is returned when an item does not exist.
var ErrNotFound = errors.New("secret not found")

// Store is a place secrets live.
type Store interface {
	Get(item string) ([]byte, error)
	Set(item string, value []byte) error
	Delete(item string) error
	// Kind is the storage kind reported to the gateway, in the contract's
	// vocabulary: keychain or file. (secure_enclave and tpm are the
	// contract's other values; this helper does not use hardware keys.)
	Kind() string
	// Location is a human description of where items are kept.
	Location() string
}

const service = "acog"

// Storage kinds reported to the gateway.
const (
	KindKeychain = "keychain"
	KindFile     = "file"
)

// Keyring is the OS credential store.
type Keyring struct{}

func (Keyring) Get(item string) ([]byte, error) {
	v, err := keyring.Get(service, item)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return []byte(v), nil
}

func (Keyring) Set(item string, value []byte) error {
	return keyring.Set(service, item, string(value))
}

func (Keyring) Delete(item string) error {
	err := keyring.Delete(service, item)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

func (Keyring) Kind() string { return KindKeychain }

func (k Keyring) os() string { return runtime.GOOS }

func (k Keyring) Location() string {
	switch k.os() {
	case "darwin":
		return "macOS login keychain (software key; other programs you run can read it with /usr/bin/security)"
	case "windows":
		return "Windows Credential Manager (software key)"
	default:
		return "Secret Service keyring via D-Bus (software key)"
	}
}

// Files keeps each item in an owner-only file under Dir.
type Files struct{ Dir string }

func (f Files) path(item string) (string, error) {
	if item == "" || strings.ContainsAny(item, `/\:`) || strings.Contains(item, "..") {
		return "", fmt.Errorf("invalid secret item name %q", item)
	}
	return filepath.Join(f.Dir, item), nil
}

func (f Files) Get(item string) ([]byte, error) {
	p, err := f.path(item)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := fsutil.CheckPrivateFile(p); err != nil {
		return nil, err
	}
	return b, nil
}

func (f Files) Set(item string, value []byte) error {
	p, err := f.path(item)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p, value, 0o600)
}

func (f Files) Delete(item string) error {
	p, err := f.path(item)
	if err != nil {
		return err
	}
	err = os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (Files) Kind() string { return KindFile }

func (f Files) Location() string {
	return "owner-only files in " + f.Dir + " (software key; no OS keychain was reachable)"
}

// Open picks the store. mode is "auto" (OS store if reachable, else files),
// "keychain" (OS store or error), or "file". fileDir is used for "file" and the
// fallback.
func Open(mode, fileDir string) (Store, error) {
	switch mode {
	case "file":
		return Files{Dir: fileDir}, nil
	case "keychain", "auto", "":
		_, err := keyring.Get(service, "probe")
		if err == nil || errors.Is(err, keyring.ErrNotFound) {
			return Keyring{}, nil
		}
		if mode == "keychain" {
			return nil, fmt.Errorf("OS keychain unavailable: %w", err)
		}
		return Files{Dir: fileDir}, nil
	default:
		return nil, fmt.Errorf("unknown secret store %q (auto, keychain, file)", mode)
	}
}
