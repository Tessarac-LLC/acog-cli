package login

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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

// Red-team finding 2: when the rotated refresh token cannot be stored, the
// process keeps it in memory and uses it next, so the old (spent) token is
// never re-presented and the grant is not deleted as reused.
func TestRotatedRefreshStoreFailureDoesNotEndGrant(t *testing.T) {
	e := setup(t)
	e.login(t)
	// Any re-presentation of a rotated token is reuse here, as it is for the
	// real gateway once 60 s have passed (refreshes come ~240 s apart).
	e.gw.Set(func(s *fakegw.Server) { s.LostResponseWindow = -1 })
	fs := &flakyStore{Store: e.store, fail: true}
	var logs []string
	f := &tokens.SigninFetcher{Profile: "p", Store: fs, Client: e.cl, Log: func(s string) { logs = append(logs, s) }}
	for i := 0; i < 3; i++ {
		if _, err := f.Fetch(context.Background()); err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
	}
	for _, id := range e.gw.GrantIDs() {
		if e.gw.GrantRevoked(id) {
			t.Fatal("a failed keychain write led to refresh-token reuse and the grant was deleted")
		}
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "sign-in ends when it exits") {
		t.Fatalf("the user was not told: %q", logs)
	}
	// Once the store works again the in-memory token is persisted.
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	g := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatalf("a new process could not continue from the stored token: %v", err)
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
