// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Listen opens the proxy's listener. spec is "unix:<path>" for a Unix socket
// created 0600, or "<loopback-ip>:<port>" for loopback TCP. Any non-loopback
// address is refused.
func Listen(spec string) (net.Listener, error) {
	if path, ok := strings.CutPrefix(spec, "unix:"); ok {
		if path == "" {
			return nil, errors.New("unix: needs a socket path")
		}
		return listenUnix(path)
	}
	host, port, err := net.SplitHostPort(spec)
	if err != nil {
		return nil, fmt.Errorf("listen address %q: %w", spec, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("listen address %q: the proxy binds only a loopback IP (127.0.0.1 or ::1)", spec)
	}
	return net.Listen("tcp", net.JoinHostPort(ip.String(), port))
}

// removeStaleSocket deletes path only if it is a socket nobody answers on.
func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket; refusing to replace it", path)
	}
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return fmt.Errorf("%s is in use by another process", path)
	}
	return os.Remove(path)
}

// Check reports whether something accepts connections on the listen spec
// ("unix:<path>" or a loopback host:port). It connects and closes; it sends no
// request.
func Check(spec string, timeout time.Duration) error {
	network, addr := "tcp", spec
	if path, ok := strings.CutPrefix(spec, "unix:"); ok {
		network, addr = "unix", path
	}
	c, err := net.DialTimeout(network, addr, timeout)
	if err != nil {
		return err
	}
	return c.Close()
}
