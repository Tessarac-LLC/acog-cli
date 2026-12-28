// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build windows

package proxy

import "net"

// listenUnix on Windows: AF_UNIX sockets inherit the directory's ACL (the
// user's profile directory is private to the user); file modes do not apply.
func listenUnix(path string) (net.Listener, error) {
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	return net.Listen("unix", path)
}
