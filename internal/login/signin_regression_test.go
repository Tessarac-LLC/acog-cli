// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package login

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/lock"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

func (e *env) manager(cl *gwclient.Client, st secrets.Store) *tokens.Manager {
	return &tokens.Manager{Profile: "p", Dirs: e.dirs, Client: cl,
		Fetcher: &tokens.SigninFetcher{Profile: "p", Store: st, Client: cl}}
}

func (e *env) lockFn(f func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	l, err := lock.Acquire(ctx, tokens.LockPath(e.dirs, "p"))
	if err != nil {
		return err
	}
	defer l.Release()
	return f()
}

// Red-team finding 1: a sign-in (cached access token, refresh token, DPoP
// proofs) is never sent to a gateway other than the one that issued it.
func TestSigninNeverSentToAnotherGateway(t *testing.T) {
	e := setup(t)
	e.login(t)
	mA := e.manager(e.cl, e.store)
	tokA, err := mA.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	var mu sync.Mutex
	var seen []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Header.Get("X-Acog-Key")+" "+r.Header.Get("DPoP")+" "+string(b))
		mu.Unlock()
		w.WriteHeader(503)
	}))
	defer other.Close()
	mB := e.manager(gwclient.New(other.URL, "t"), e.store)
	got, err := mB.Get(context.Background())
	if err == nil || got != "" {
		t.Fatalf("sign-in for %s used against %s: token %q", e.gw.GatewayURL(), other.URL, got)
	}
	if !strings.Contains(err.Error(), "signed in to") {
		t.Fatalf("unhelpful error: %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the other gateway received %d requests: %q", n, seen)
	}
	_ = tokA
}

// Red-team finding 4: a long-running process (acog proxy) follows a new
// sign-in without a restart.
func TestRunningProcessFollowsReLogin(t *testing.T) {
	e := setup(t)
	e.login(t)
	m := e.manager(e.cl, e.store)
	if _, err := m.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.login(t)
	m.Clear()
	if _, err := m.Get(context.Background()); err != nil {
		t.Fatalf("running process could not refresh after re-login: %v", err)
	}
}

type flakyStore struct {
	secrets.Store
	mu   sync.Mutex
	fail bool
}

func (f *flakyStore) Set(item string, v []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail && strings.HasSuffix(item, ".refresh-token") {
		return errors.New("keychain locked")
	}
	return f.Store.Set(item, v)
}

// Red-team findings 2 and round-2 F4: when the rotated refresh token cannot
// be stored in the secret store, it goes to the owner-only fallback file, so
// OTHER acog processes (apiKeyHelper, Codex, SDK callables each run their own)
// use it next and the spent token is never re-presented.
func TestRotatedRefreshStoreFailureDoesNotEndGrant(t *testing.T) {
	e := setup(t)
	e.login(t)
	// Any re-presentation of a rotated token is reuse here, as it is for the
	// real gateway once 60 s have passed (refreshes come ~240 s apart).
	e.gw.Set(func(s *fakegw.Server) { s.LostResponseWindow = -1 })
	fs := &flakyStore{Store: e.store, fail: true}
	fb := t.TempDir()
	var logs []string
	proc := func() *tokens.SigninFetcher { // a fresh fetcher = a separate acog process
		return &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl, FallbackDir: fb,
			Log: func(s string) { logs = append(logs, s) }}
	}
	for i := 0; i < 3; i++ {
		if _, err := proc().Fetch(context.Background()); err != nil {
			t.Fatalf("process %d: %v", i, err)
		}
	}
	for _, id := range e.gw.GrantIDs() {
		if e.gw.GrantRevoked(id) {
			t.Fatal("a failed keychain write led to refresh-token reuse and the grant was deleted")
		}
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "owner-only file") {
		t.Fatalf("the user was not told where the token went: %q", logs)
	}
	if files := tokens.FallbackFiles(fb, "p"); len(files) != 1 {
		t.Fatalf("fallback files: %v", files)
	} else if fi, _ := os.Stat(files[0]); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("fallback file mode %v", fi.Mode().Perm())
	}
	// The keychain works again: the next process stores the token there and
	// removes the fallback file.
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	if _, err := proc().Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files := tokens.FallbackFiles(fb, "p"); len(files) != 0 {
		t.Fatalf("fallback file left after the keychain recovered: %v", files)
	}
	g := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatalf("a process without the fallback dir could not continue: %v", err)
	}
}

// With nowhere to keep it, the process keeps the token in memory and says the
// sign-in ends at the next refresh by any other process.
func TestRotatedRefreshNowhereToStoreIsReported(t *testing.T) {
	e := setup(t)
	e.login(t)
	fs := &flakyStore{Store: e.store, fail: true}
	var logs []string
	f := &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl, Log: func(s string) { logs = append(logs, s) }}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "next refresh by any other acog process") {
		t.Fatalf("not reported: %q", logs)
	}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("the same process lost its in-memory token: %v", err)
	}
}

// Round-2 F5: a sign-in refresh respects the caller's deadline (Codex kills
// auth.command at timeout_ms).
func TestSigninRefreshRespectsDeadline(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.gw.Set(func(s *fakegw.Server) { s.ExchangeDelay = 5 * time.Second })
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := f.Fetch(ctx)
	if d := time.Since(start); err == nil || d > 3500*time.Millisecond {
		t.Fatalf("took %s (err %v), past the 3.5 s deadline", d, err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	start = time.Now()
	if _, err := f.Fetch(ctx2); err == nil || !strings.Contains(err.Error(), "not enough time") || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("started a refresh it could not finish: %v after %s", err, time.Since(start))
	}
}

// Round-2 F8: re-login to another gateway revokes the old grant at the OLD
// gateway, never sending its refresh token to the new one.
func TestReLoginElsewhereRevokesAtOldGateway(t *testing.T) {
	e := setup(t)
	e.login(t)
	oldGrant := e.gw.GrantIDs()[0]
	gwB := fakegw.New()
	defer gwB.Close()
	if _, err := Login(context.Background(), Options{Profile: "p", Client: gwclient.New(gwB.GatewayURL(), "t"), Store: e.store,
		Resource: gwB.GatewayURL(), OpenBrowser: browser(t), Timeout: 10 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if !e.gw.GrantRevoked(oldGrant) {
		t.Fatal("the replaced grant was not revoked at its own gateway")
	}
	for _, id := range gwB.GrantIDs() {
		if gwB.GrantRevoked(id) {
			t.Fatal("the new gateway's grant was revoked")
		}
	}
	if got := len(gwB.GrantIDs()); got != 1 {
		t.Fatalf("gateway B grants %d", got)
	}
}

type hookStore struct {
	secrets.Store
	once sync.Once
	hook func()
}

func (h *hookStore) Set(item string, v []byte) error {
	if strings.HasSuffix(item, ".refresh-token") {
		h.once.Do(h.hook)
	}
	return h.Store.Set(item, v)
}

// Red-team finding 3: `acog login` started while a refresher is between its
// refresh and its store waits for the profile lock, so the refresher cannot
// overwrite the new sign-in with the old grant's token.
func TestLoginDuringRefreshKeepsNewSignin(t *testing.T) {
	e := setup(t)
	e.login(t)
	loginDone := make(chan error, 1)
	hs := &hookStore{Store: e.store, hook: func() {
		go func() {
			_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store,
				Resource: e.gw.GatewayURL(), OpenBrowser: browser(t), Timeout: 10 * time.Second, Lock: e.lockFn})
			loginDone <- err
		}()
		time.Sleep(300 * time.Millisecond) // login reaches its locked section
	}}
	m := e.manager(e.cl, hs) // Manager holds the profile lock around the refresh
	if _, err := m.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-loginDone; err != nil {
		t.Fatal(err)
	}
	g := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatalf("the new sign-in is unusable after racing a refresher: %v", err)
	}
}

type failItem struct {
	secrets.Store
	item string
}

func (f *failItem) Set(item string, v []byte) error {
	if strings.HasSuffix(item, f.item) {
		return errors.New("keychain write failed")
	}
	return f.Store.Set(item, v)
}

// Round-2 F2: a login that fails partway through storing never leaves gateway
// B's credentials paired with gateway A.
func TestPartialLoginWriteNeverPairsWithOldGateway(t *testing.T) {
	for _, failing := range []string{".refresh-token", ".signin-gateway", ".device-key"} {
		t.Run(failing, func(t *testing.T) {
			e := setup(t)
			e.login(t) // signed in to A
			gwB := fakegw.New()
			defer gwB.Close()
			_, err := Login(context.Background(), Options{Profile: "p", Client: gwclient.New(gwB.GatewayURL(), "t"),
				Store: &failItem{Store: e.store, item: failing}, Resource: gwB.GatewayURL(),
				OpenBrowser: browser(t), Timeout: 10 * time.Second})
			if err == nil {
				t.Fatal("login reported success despite a failed write")
			}
			reqs := func() int { return fakegw.Get(e.gw, func(s *fakegw.Server) int { return s.TokenRequests }) }
			reqsB := func() int { return fakegw.Get(gwB, func(s *fakegw.Server) int { return s.TokenRequests }) }
			// round-3 finding 10: the new grant that could not be stored is ended
			for _, id := range gwB.GrantIDs() {
				if !gwB.GrantRevoked(id) {
					t.Fatal("the new grant was left live after a failed store")
				}
			}
			before, beforeB := reqs(), reqsB()
			f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
			if _, err := f.Fetch(context.Background()); err == nil {
				t.Fatal("the half-written profile still refreshes against gateway A")
			}
			if reqs() != before {
				t.Fatal("gateway A was sent gateway B's credentials")
			}
			fB := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: gwclient.New(gwB.GatewayURL(), "t")}
			_, _ = fB.Fetch(context.Background())
			if reqsB() != beforeB {
				t.Fatal("gateway B was sent gateway A's credentials")
			}
		})
	}
}

// Round-2 F9 (store-retry, dpop-hint).
func TestStoreRetriesThenSucceedsAndClockHint(t *testing.T) {
	e := setup(t)
	e.login(t)
	cs := &countingStore{Store: e.store, failFirst: 2}
	fb := t.TempDir()
	f := &tokens.SigninFetcher{Profile: "p", Store: cs, Client: e.cl, FallbackDir: fb}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(fb); len(ents) != 0 {
		t.Fatal("fell back to a file although a retry succeeded")
	}
	// a skewed clock: the gateway refuses the proof's iat
	e.gw.Set(func(s *fakegw.Server) { s.Now = func() time.Time { return time.Now().Add(5 * time.Minute) } })
	_, err := f.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "system clock") {
		t.Fatalf("no clock hint: %v", err)
	}
}

type countingStore struct {
	secrets.Store
	mu        sync.Mutex
	failFirst int
}

func (c *countingStore) Set(item string, v []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.HasSuffix(item, ".refresh-token") && c.failFirst > 0 {
		c.failFirst--
		return errors.New("busy")
	}
	return c.Store.Set(item, v)
}

// Round-2 F9 (unstored-reset): an in-memory token from an old sign-in is
// dropped when the user signs in again, so the process follows the new grant.
func TestUnstoredTokenDroppedOnReLogin(t *testing.T) {
	e := setup(t)
	e.login(t)
	fs := &flakyStore{Store: e.store, fail: true}
	f := &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl} // no fallback dir: memory only
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	e.login(t)
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("process kept the old sign-in's token after re-login: %v", err)
	}
}

// Round-3 findings 1 and 4: logout revokes with the LIVE token from the
// fallback file and deletes the file; a fallback file that cannot be removed
// is kept current, so no process re-presents a spent token.
func TestLogoutUsesAndDeletesFallbackToken(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.gw.Set(func(s *fakegw.Server) { s.LostResponseWindow = -1 })
	fs := &flakyStore{Store: e.store, fail: true}
	fb := t.TempDir()
	f := &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl, FallbackDir: fb}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	files := tokens.FallbackFiles(fb, "p")
	if len(files) != 1 {
		t.Fatalf("fallback files %v", files)
	}
	live, _ := os.ReadFile(files[0])
	ok, err := Logout(context.Background(), "p", "t", e.store, fb)
	if err != nil || !ok {
		t.Fatalf("logout: %v %v", ok, err)
	}
	if got := fakegw.Get(e.gw, func(s *fakegw.Server) string { return s.LastRevoked }); got != string(live) {
		t.Fatal("logout revoked a stale refresh token instead of the live one")
	}
	if left := tokens.FallbackFiles(fb, "p"); len(left) != 0 {
		t.Fatalf("live refresh token left on disk after logout: %v", left)
	}
	if _, err := e.store.Get(tokens.GatewayItem("p")); err == nil {
		t.Fatal("gateway binding left after logout")
	}
}

func TestUnremovableFallbackKeptCurrent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory modes do not stop deletion on Windows")
	}
	e := setup(t)
	e.login(t)
	e.gw.Set(func(s *fakegw.Server) { s.LostResponseWindow = -1 })
	fs := &flakyStore{Store: e.store, fail: true}
	fb := t.TempDir()
	proc := func() *tokens.SigninFetcher {
		return &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl, FallbackDir: fb}
	}
	if _, err := proc().Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	if err := os.Chmod(fb, 0o500); err != nil { // the file cannot be removed now
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fb, 0o700) })
	for i := 0; i < 3; i++ { // separate processes: each reads the file first
		if _, err := proc().Fetch(context.Background()); err != nil {
			t.Fatalf("process %d: %v", i, err)
		}
	}
	for _, id := range e.gw.GrantIDs() {
		if e.gw.GrantRevoked(id) {
			t.Fatal("a stale fallback file caused refresh-token reuse")
		}
	}
}

// Round-3 finding 6 (M12): a fallback file readable by others is ignored.
func TestLooseFallbackFileIgnored(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
	e := setup(t)
	e.login(t)
	fb := t.TempDir()
	k, _ := tokens.LoadDeviceKey(e.store, "p")
	_ = os.MkdirAll(filepath.Join(fb, "p"), 0o700)
	p := filepath.Join(fb, "p", gwclient.NewDPoP(k).Thumbprint()+".refresh-token")
	_ = os.WriteFile(p, []byte("acog_grt_planted"), 0o644)
	_ = os.Chmod(p, 0o644)
	if got := tokens.LiveRefreshToken(e.store, "p", fb); got == "acog_grt_planted" {
		t.Fatal("a world-readable fallback file was trusted")
	}
}

// Round-4 finding 1: one profile's logout never touches another profile's
// fallback token, even when one name is a prefix of the other.
func TestFallbackCleanupIsPerProfile(t *testing.T) {
	fb := t.TempDir()
	for _, prof := range []string{"a", "a-b"} {
		_ = os.MkdirAll(filepath.Join(fb, prof), 0o700)
		_ = os.WriteFile(filepath.Join(fb, prof, "JKT.refresh-token"), []byte("acog_grt_"+prof), 0o600)
	}
	if err := tokens.ClearFallback(fb, "a"); err != nil {
		t.Fatal(err)
	}
	if got := tokens.FallbackFiles(fb, "a-b"); len(got) != 1 {
		t.Fatal("clearing profile a deleted profile a-b's fallback token")
	}
	if got := tokens.FallbackFiles(fb, "a"); len(got) != 0 {
		t.Fatal("profile a's fallback token not cleared")
	}
}

// Round-4 finding 2: a login that cannot take the profile lock leaves the
// existing sign-in untouched (and ends only the grant it just obtained).
func TestLoginLockFailureKeepsExistingSignin(t *testing.T) {
	e := setup(t)
	e.login(t)
	before, _ := e.store.Get(tokens.RefreshItem("p"))
	busy := func(func() error) error { return errors.New("profile busy") }
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store,
		Resource: e.gw.GatewayURL(), OpenBrowser: browser(t), Timeout: 10 * time.Second, Lock: busy})
	if err == nil {
		t.Fatal("login reported success without the lock")
	}
	after, aerr := e.store.Get(tokens.RefreshItem("p"))
	if aerr != nil || string(after) != string(before) {
		t.Fatalf("existing sign-in changed by a login that never took the lock: %v", aerr)
	}
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("existing sign-in no longer works: %v", err)
	}
	revoked := 0
	for _, id := range e.gw.GrantIDs() {
		if e.gw.GrantRevoked(id) {
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatalf("want only the new, unstored grant ended; %d revoked", revoked)
	}
}

// Round-4 finding 12 (N1): re-login deletes the old sign-in's fallback file.
func TestReLoginClearsOldFallback(t *testing.T) {
	e := setup(t)
	e.login(t)
	fb := t.TempDir()
	fs := &flakyStore{Store: e.store, fail: true}
	f := &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl, FallbackDir: fb}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(tokens.FallbackFiles(fb, "p")) != 1 {
		t.Fatal("setup: no fallback file")
	}
	if _, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, FallbackDir: fb,
		Resource: e.gw.GatewayURL(), OpenBrowser: browser(t), Timeout: 10 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got := tokens.FallbackFiles(fb, "p"); len(got) != 0 {
		t.Fatalf("old sign-in's fallback token left after re-login: %v", got)
	}
}
