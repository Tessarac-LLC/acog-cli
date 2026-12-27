// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build unix

package proxy

import (
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
)

var umaskMu sync.Mutex

// listenUnix creates the socket with umask 0177 so it is 0600 from the moment
// it exists (no chmod race), then confirms the mode.
func listenUnix(path string) (net.Listener, error) {
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	umaskMu.Lock()
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		ln.Close()
		return nil, fmt.Errorf("socket %s is not 0600", path)
	}
	return ln, nil
}
