// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package login

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestNoBrowserDoesNotClaimToOpenOne pins the --no-browser wording: with no
// browser to open, login must not say it is opening one, and must say the URL
// has to be opened on this computer (the redirect goes to its loopback).
func TestNoBrowserDoesNotClaimToOpenOne(t *testing.T) {
	e := setup(t)
	out := &lockedBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Login(ctx, Options{Profile: "p", Client: e.cl, Store: e.store,
			Resource: e.gw.GatewayURL(), Timeout: 5 * time.Second, Out: out})
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "/authorize?") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	text := out.String()
	if !strings.Contains(text, "/authorize?") {
		t.Fatalf("no sign-in URL printed: %q", text)
	}
	if strings.Contains(text, "Opening your browser") {
		t.Fatalf("--no-browser output claims to open a browser: %q", text)
	}
	if !strings.Contains(text, "on this computer") {
		t.Fatalf("--no-browser output does not say where to open the URL: %q", text)
	}
}

// TestBrowserWordingUnchanged keeps the normal path's message.
func TestBrowserWordingUnchanged(t *testing.T) {
	e := setup(t)
	out := &lockedBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		_, err := Login(ctx, Options{Profile: "p", Client: e.cl, Store: e.store,
			Resource: e.gw.GatewayURL(), Timeout: 5 * time.Second, Out: out,
			OpenBrowser: func(u string) error { got <- u; return nil }})
		done <- err
	}()
	<-got
	cancel()
	<-done
	if !strings.Contains(out.String(), "Opening your browser to sign in. If it does not open, visit:") {
		t.Fatalf("browser path wording changed: %q", out.String())
	}
}
