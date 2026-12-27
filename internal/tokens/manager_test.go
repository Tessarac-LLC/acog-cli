package tokens

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/lock"
	"github.com/Tessarac-LLC/acog-cli/internal/sources"
)

// clock is a settable time source shared by the fake gateway and the helper.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type fixture struct {
	gw    *fakegw.Server
	clk   *clock
	dirs  config.Dirs
	cl    *gwclient.Client
	notes []string
	mu    sync.Mutex
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	gw := fakegw.New()
	gw.Now = clk.Now
	t.Cleanup(gw.Close)
	d := t.TempDir()
	return &fixture{gw: gw, clk: clk, dirs: config.Dirs{Config: d + "/cfg", State: d + "/state"},
		cl: gwclient.New(gw.GatewayURL(), "acog-test")}
}

func (f *fixture) log(s string) { f.mu.Lock(); f.notes = append(f.notes, s); f.mu.Unlock() }

// staticSource returns a fresh platform assertion each call (like a k8s file
// rewritten by the kubelet).
type staticSource struct {
	gw    *fakegw.Server
	calls atomic.Int32
}

func (s *staticSource) Name() string { return "file:/test" }
func (s *staticSource) Assertion(context.Context, string) (string, error) {
	s.calls.Add(1)
	return s.gw.PlatformAssertion("system:serviceaccount:ns:sa", time.Hour), nil
}

func (f *fixture) manager(src sources.Source) *Manager {
	return &Manager{Profile: "p", Dirs: f.dirs, Client: f.cl, Now: f.clk.Now, Log: f.log,
		Fetcher: &AssertionFetcher{Source: src, Audience: f.gw.Audience, RuleID: f.gw.RuleID, OrgID: f.gw.OrgID, Client: f.cl}}
}

func TestCachedUntil60sBeforeExpiry(t *testing.T) {
	f := newFixture(t)
	m := f.manager(&staticSource{gw: f.gw})
	ctx := context.Background()
	t1, err := m.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.clk.Add(20 * time.Second)
	t2, _ := m.Get(ctx)
	if t1 != t2 || f.gw.TokenCount() != 1 {
		t.Fatalf("token not reused within its life (count %d)", f.gw.TokenCount())
	}
	f.clk.Add(300*time.Second - 20*time.Second - 59*time.Second) // 59 s before expiry
	t3, _ := m.Get(ctx)
	if t3 == t1 || f.gw.TokenCount() != 2 {
		t.Fatalf("token within 60 s of expiry was reused (count %d)", f.gw.TokenCount())
	}
}

func TestStatusCheckAfter30s(t *testing.T) {
	f := newFixture(t)
	m := f.manager(&staticSource{gw: f.gw})
	ctx := context.Background()
	t1, _ := m.Get(ctx)
	f.clk.Add(29 * time.Second)
	_, _ = m.Get(ctx)
	if statusCalls(f.gw) != 0 {
		t.Fatalf("status checked before 30 s (%d calls)", statusCalls(f.gw))
	}
	f.clk.Add(2 * time.Second)
	t2, _ := m.Get(ctx)
	if statusCalls(f.gw) != 1 || t2 != t1 {
		t.Fatalf("expected one status check and the same token; calls=%d same=%v", statusCalls(f.gw), t1 == t2)
	}
	// The check resets the 30 s window.
	f.clk.Add(10 * time.Second)
	_, _ = m.Get(ctx)
	if statusCalls(f.gw) != 1 {
		t.Fatalf("status re-checked inside the window (%d)", statusCalls(f.gw))
	}
}

// Scenario 17b: after a narrowing edit (deny marker) and after a Dragonfly
// flush, `acog token` callers recover within 30 s.
func TestScenario17b_RecoverAfterRevocationAndFlush(t *testing.T) {
	for name, revoke := range map[string]func(*fakegw.Server){
		"narrowing-edit": func(g *fakegw.Server) { g.RevokeAll() },
		"store-flush":    func(g *fakegw.Server) { g.Flush() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			m := f.manager(&staticSource{gw: f.gw})
			ctx := context.Background()
			t1, _ := m.Get(ctx)
			revoke(f.gw)
			f.clk.Add(31 * time.Second)
			t2, err := m.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if t2 == t1 {
				t.Fatal("revoked token still served after 30 s")
			}
			if f.gw.TokenCount() != 2 {
				t.Fatalf("expected one re-exchange, got %d mints", f.gw.TokenCount())
			}
		})
	}
}

func TestStatusUnavailableKeepsToken(t *testing.T) {
	f := newFixture(t)
	m := f.manager(&staticSource{gw: f.gw})
	ctx := context.Background()
	t1, _ := m.Get(ctx)
	f.clk.Add(31 * time.Second)
	m.Client = gwclient.New("http://127.0.0.1:1", "x") // status endpoint unreachable
	t2, err := m.Get(ctx)
	if err != nil || t2 != t1 {
		t.Fatalf("unavailable status must keep the cached token: %v", err)
	}
}

// Scenario 19: concurrent helpers after wake make one exchange.
func TestScenario19_ConcurrentHelpersOneExchange(t *testing.T) {
	f := newFixture(t)
	f.gw.Set(func(s *fakegw.Server) { s.ExchangeDelay = 150 * time.Millisecond })
	src := &staticSource{gw: f.gw}
	var wg sync.WaitGroup
	toks := make([]string, 12)
	errs := make([]error, 12)
	for i := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			toks[i], errs[i] = f.manager(src).Get(context.Background())
		}()
	}
	wg.Wait()
	for i := range toks {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if toks[i] != toks[0] {
			t.Fatal("helpers got different tokens")
		}
	}
	if n := f.gw.TokenCount(); n != 1 {
		t.Fatalf("%d exchanges for 12 concurrent helpers, want 1", n)
	}
}

func TestLockTimeoutReadsCacheOrFails(t *testing.T) {
	old := LockWait
	LockWait = 200 * time.Millisecond
	t.Cleanup(func() { LockWait = old })
	f := newFixture(t)
	m := f.manager(&staticSource{gw: f.gw})
	held, err := lock.Acquire(context.Background(), LockPath(f.dirs, "p"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	_, err = m.Get(context.Background())
	if err == nil {
		t.Fatal("expected a non-zero exit when the lock is held and nothing is cached")
	}
	// Now cache a valid token by writing it as the lock holder would.
	_ = m.write(&Entry{Token: "acog_fat_cached", ExpiresAt: f.clk.Now().Add(200 * time.Second), CheckedAt: f.clk.Now()})
	got, err := m.Replace(context.Background(), "acog_fat_other")
	if err != nil || got != "acog_fat_cached" {
		t.Fatalf("waiter should read the cache after its wait: %q %v", got, err)
	}
}

func TestRetriesTransientFailures(t *testing.T) {
	f := newFixture(t)
	f.gw.Set(func(s *fakegw.Server) { s.FailExchanges = 503 })
	m := f.manager(&staticSource{gw: f.gw})
	go func() { time.Sleep(300 * time.Millisecond); f.gw.Set(func(s *fakegw.Server) { s.FailExchanges = 0 }) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.Get(ctx); err != nil {
		t.Fatalf("expected recovery after 503s: %v", err)
	}
}

func TestPermanentRefusalNotRetried(t *testing.T) {
	f := newFixture(t)
	src := &staticSource{gw: f.gw}
	m := f.manager(src)
	m.Fetcher.(*AssertionFetcher).OrgID = "org_other"
	_, err := m.Get(context.Background())
	if !gwclient.IsCode(err, "invalid_grant") {
		t.Fatalf("want invalid_grant, got %v", err)
	}
	if src.calls.Load() != 1 {
		t.Fatalf("invalid_grant was retried (%d calls)", src.calls.Load())
	}
	var ge *gwclient.Error
	if !errors.As(err, &ge) {
		t.Fatal("error type lost")
	}
}

func statusCalls(g *fakegw.Server) int {
	return fakegw.Get(g, func(s *fakegw.Server) int { return s.StatusCalls })
}
