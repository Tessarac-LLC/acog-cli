// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package tokens turns a source into a valid ACOG access token for
// `acog token`:
//
//   - a cached token is used until 60 s before it expires;
//   - a cached token whose last check is older than 30 s is first checked with
//     GET /v1/token/status, and re-exchanged only if the answer is "revoked"
//     ("unavailable" keeps the cached token, which still dies on schedule);
//   - one refresher per profile: an OS advisory lock is held around
//     read-refresh-write; waiters block at most 8 s and then read the cache, and
//     exit non-zero if it holds no valid token;
//   - 429 and 5xx answers are retried with jittered backoff inside the deadline.
package tokens

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fsutil"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/lock"
)

// Timings from the spec; variables so tests can shorten them.
var (
	PreExpiry     = 60 * time.Second
	CheckInterval = 30 * time.Second
	LockWait      = 8 * time.Second
	// FetchBudget bounds one fetch including retries, so the profile lock is
	// never held for long (a Retry-After longer than what is left ends the
	// attempt instead of sleeping with the lock held).
	FetchBudget = 10 * time.Second
	// RevokedJitter spreads re-exchanges after a revocation or a store flush,
	// so a fleet does not re-exchange in the same instant.
	RevokedJitter = 2 * time.Second
)

// Fetcher obtains a fresh access token from the gateway. It runs with the
// profile lock held.
type Fetcher interface {
	// ID distinguishes cache entries of different sources in one profile.
	ID() string
	Fetch(ctx context.Context) (*gwclient.TokenResponse, error)
}

// Entry is one cached access token.
type Entry struct {
	Token     string    `json:"access_token"`
	ExpiresAt time.Time `json:"expires_at"`
	CheckedAt time.Time `json:"checked_at"`
	Source    string    `json:"source"`
	// Gateway is the gateway the token was issued by; an entry is never used
	// against another gateway.
	Gateway string `json:"gateway"`
}

// Manager gets tokens for one profile and source.
type Manager struct {
	Profile string
	Dirs    config.Dirs
	Client  *gwclient.Client
	Fetcher Fetcher
	Now     func() time.Time
	// Log receives one-line notices (stderr in the CLI). Never a token.
	Log func(string)

	inproc     sync.Once
	inprocSema chan struct{} // one refresher per process (the file lock is per open file)
}

// acquireInProcess waits for this process's own in-flight refresh, so the
// proxy's concurrent requests share one refresh instead of timing out on the
// file lock their own process holds.
func (m *Manager) acquireInProcess(ctx context.Context) (func(), error) {
	m.inproc.Do(func() { m.inprocSema = make(chan struct{}, 1) })
	select {
	case m.inprocSema <- struct{}{}:
		return func() { <-m.inprocSema }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) log(s string) {
	if m.Log != nil {
		m.Log(s)
	}
}

func (m *Manager) cachePath() string {
	h := sha256.Sum256([]byte(m.Fetcher.ID() + "|" + m.Client.Base))
	return filepath.Join(m.Dirs.State, "tokens", m.Profile+"-"+hex.EncodeToString(h[:8])+".json")
}

// LockPath is the profile's refresher lock.
func LockPath(d config.Dirs, profile string) string {
	return filepath.Join(d.State, "locks", profile+".lock")
}

func (m *Manager) read() (*Entry, error) {
	p := m.cachePath()
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := fsutil.CheckPrivateFile(p); err != nil {
		return nil, err
	}
	var e Entry
	if json.Unmarshal(b, &e) != nil || e.Token == "" || e.Gateway != m.Client.Base {
		return nil, nil // corrupt, or for another gateway: treat as empty, it is rewritten
	}
	return &e, nil
}

func (m *Manager) write(e *Entry) error {
	b, _ := json.Marshal(e)
	return fsutil.WriteFileAtomic(m.cachePath(), b, 0o600)
}

func (m *Manager) usable(e *Entry) bool {
	return e != nil && m.now().Add(PreExpiry).Before(e.ExpiresAt)
}

// Get returns a valid access token.
func (m *Manager) Get(ctx context.Context) (string, error) {
	return m.get(ctx, "")
}

// Replace returns a token other than bad, re-exchanging if the cache still
// holds bad (used by the proxy after token_revoked).
func (m *Manager) Replace(ctx context.Context, bad string) (string, error) {
	return m.get(ctx, bad)
}

func (m *Manager) get(ctx context.Context, bad string) (string, error) {
	e, err := m.read()
	if err != nil {
		return "", err
	}
	if m.usable(e) && e.Token != bad {
		if m.now().Sub(e.CheckedAt) < CheckInterval {
			return e.Token, nil
		}
		switch m.Client.TokenStatus(ctx, e.Token) {
		case gwclient.StatusActive:
			e.CheckedAt = m.now()
			_ = m.write(e) // best effort: a lost write only means an early re-check
			return e.Token, nil
		case gwclient.StatusUnavailable:
			return e.Token, nil
		default: // revoked
			m.log("cached token was revoked; exchanging again")
			bad = e.Token
		}
	}
	if bad != "" {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(jitter(RevokedJitter)):
		}
	}

	// Same-process callers wait for the in-flight refresh (bounded by its
	// FetchBudget); other processes wait on the file lock for at most LockWait.
	wctx, cancel := context.WithTimeout(ctx, LockWait+FetchBudget)
	release, err := m.acquireInProcess(wctx)
	cancel()
	if err != nil {
		return "", errors.New("timed out waiting for this process's own token refresh; retry")
	}
	defer release()
	lctx, cancel := context.WithTimeout(ctx, LockWait)
	l, err := lock.Acquire(lctx, LockPath(m.Dirs, m.Profile))
	cancel()
	if err != nil {
		if errors.Is(err, lock.ErrTimeout) {
			if e, _ := m.read(); m.usable(e) && e.Token != bad {
				return e.Token, nil
			}
			return "", errors.New("another acog process is refreshing this profile's token and none is cached yet; retry")
		}
		return "", err
	}
	defer l.Release()

	// Another process may have refreshed while we waited.
	if e, _ := m.read(); m.usable(e) && e.Token != bad && (bad != "" || e.CheckedAt.After(m.now().Add(-CheckInterval))) {
		return e.Token, nil
	}
	fctx, cancel := context.WithTimeout(ctx, FetchBudget)
	t, err := m.fetchWithRetry(fctx)
	cancel()
	if err != nil {
		return "", err
	}
	now := m.now()
	ne := &Entry{Token: t.AccessToken, ExpiresAt: now.Add(time.Duration(t.ExpiresIn) * time.Second),
		CheckedAt: now, Source: m.Fetcher.ID(), Gateway: m.Client.Base}
	if err := m.write(ne); err != nil {
		m.log("could not write the token cache: " + err.Error())
	}
	return ne.Token, nil
}

func (m *Manager) fetchWithRetry(ctx context.Context) (*gwclient.TokenResponse, error) {
	backoff := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		t, err := m.Fetcher.Fetch(ctx)
		if err == nil {
			return t, nil
		}
		if !gwclient.Retryable(err) || attempt >= 4 {
			return nil, err
		}
		wait := backoff + jitter(backoff)
		var ge *gwclient.Error
		if errors.As(err, &ge) && ge.RetryAfter > 0 {
			wait = ge.RetryAfter + jitter(250*time.Millisecond)
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < wait {
			return nil, err
		}
		m.log(fmt.Sprintf("token request failed (%v); retrying in %s", err, wait.Round(10*time.Millisecond)))
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(wait):
		}
		backoff *= 2
	}
}

// Seed caches a token obtained outside Get (the first token of a sign-in).
func (m *Manager) Seed(t *gwclient.TokenResponse) error {
	now := m.now()
	return m.write(&Entry{Token: t.AccessToken, ExpiresAt: now.Add(time.Duration(t.ExpiresIn) * time.Second),
		CheckedAt: now, Source: m.Fetcher.ID(), Gateway: m.Client.Base})
}

// Clear deletes the cached token.
func (m *Manager) Clear() { _ = os.Remove(m.cachePath()) }

// jitter returns a uniform duration in [0, limit) from crypto/rand.
func jitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return limit / 2
	}
	return time.Duration(n.Int64())
}
