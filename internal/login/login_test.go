// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

const devEmail = "dev@example.com"

// terminal answers prompts one line per read; each answer is computed when
// the prompt reads it (so a test can type the code that was just emailed).
type terminal struct {
	mu      sync.Mutex
	answers []func() string
	asked   int
}

func (t *terminal) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.asked >= len(t.answers) {
		return 0, io.EOF
	}
	line := t.answers[t.asked]() + "\n"
	t.asked++
	return copy(p, line), nil
}

func typed(s string) func() string { return func() string { return s } }

// mailed types the code most recently emailed to addr.
func mailed(gw *fakegw.Server, addr string) func() string {
	return func() string { return gw.Mailbox(addr) }
}

// out is a goroutine-safe output buffer.
type out struct {
	mu sync.Mutex
	b  strings.Builder
}

func (o *out) Write(p []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(p) }
func (o *out) String() string              { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

type env struct {
	gw    *fakegw.Server
	cl    *gwclient.Client
	store secrets.Store
	dirs  config.Dirs
}

func setup(t *testing.T) *env {
	gw := fakegw.New()
	t.Cleanup(gw.Close)
	d := t.TempDir()
	return &env{gw: gw, cl: gwclient.New(gw.GatewayURL(), "test"), store: secrets.Files{Dir: d + "/secrets"},
		dirs: config.Dirs{Config: d + "/cfg", State: d + "/state"}}
}

func singleOrg() *fakegw.Account {
	return &fakegw.Account{Memberships: []fakegw.Membership{{OrgID: "org_test", OrgName: "Test", CanUse: true}}}
}

// emailOpts is a default email sign-in on gw for devEmail (one organization,
// no second factor), answering with the emailed code.
func emailOpts(gw *fakegw.Server, cl *gwclient.Client, st secrets.Store) Options {
	if fakegw.Get(gw, func(s *fakegw.Server) *fakegw.Account { return s.Accounts[devEmail] }) == nil {
		gw.AddAccount(devEmail, singleOrg())
	}
	return Options{Profile: "p", Client: cl, Store: st, Email: devEmail,
		In: &terminal{answers: []func() string{mailed(gw, devEmail)}}, Out: io.Discard}
}

func withLockOpt(o Options, l func(func() error) error) Options { o.Lock = l; return o }
func withFallbackOpt(o Options, dir string) Options             { o.FallbackDir = dir; return o }

func (e *env) login(t *testing.T) *gwclient.TokenResponse {
	t.Helper()
	tok, err := Login(context.Background(), emailOpts(e.gw, e.cl, e.store))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// noWait replaces the device-flow sleep; each call runs hook (if any) first.
func noWait(sleeps *[]time.Duration, hook func()) func(context.Context, time.Duration) error {
	var mu sync.Mutex
	return func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		*sleeps = append(*sleeps, d)
		mu.Unlock()
		if hook != nil {
			hook()
		}
		return ctx.Err()
	}
}

func TestEmailLoginStoresKeyAndRefreshAndRefreshRotates(t *testing.T) {
	e := setup(t)
	tok := e.login(t)
	if !strings.HasPrefix(tok.AccessToken, "acog_fat_") {
		t.Fatal("no access token")
	}
	rt1, err := e.store.Get(tokens.RefreshItem("p"))
	if err != nil || !strings.HasPrefix(string(rt1), "acog_grt_") {
		t.Fatalf("refresh token not stored: %v", err)
	}
	if _, err := tokens.LoadDeviceKey(e.store, "p"); err != nil {
		t.Fatalf("device key not stored: %v", err)
	}
	if got := fakegw.Get(e.gw, func(s *fakegw.Server) string { return s.LoginKeyStorage }); got != "file" {
		t.Fatalf("key_storage %q, want the gateway's value \"file\"", got)
	}
	// The refresh only succeeds with the stored key: the grant is bound to it.
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt2, _ := e.store.Get(tokens.RefreshItem("p"))
	if string(rt2) == string(rt1) {
		t.Fatal("refresh token was not rotated in storage")
	}
}

func TestEmailAskedAndValidated(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Out: &o,
		In: &terminal{answers: []func() string{typed("not-an-email"), typed(devEmail), typed("12ab"), mailed(e.gw, devEmail)}}})
	if err != nil {
		t.Fatal(err)
	}
	text := o.String()
	for _, want := range []string{"Email: ", `"not-an-email" is not an email address.`, "a 6-digit sign-in code is on its way (valid 10 minutes)",
		"Code from the email: ", "The code is the 6 digits in the email."} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(strings.ToLower(text), "opening") || strings.Contains(text, "http") {
		t.Errorf("email sign-in mentions a browser or URL:\n%s", text)
	}
}

func TestWrongCodeThenRight(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{typed("000000"), mailed(e.gw, devEmail)}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.String(), "That code is wrong or has expired. If you got more than one email, use the code in the newest one.") {
		t.Fatalf("no wrong-code message:\n%s", o.String())
	}
}

// When verify cannot evaluate the code (503 or 429), the CLI waits as told
// by Retry-After, backs off exponentially without it, never faster than every
// 5 s, and sends the same code again without asking for another.
func TestVerifyBusyBacksOffAndRetriesSameCode(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	e.gw.VerifyBusy = []fakegw.Busy{{Status: 503}, {Status: 503}, {Status: 429, RetryAfter: 2}, {Status: 503, RetryAfter: 30}, {Status: 503}}
	var sleeps []time.Duration
	var o out
	opts := Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}}
	opts.sleep = noWait(&sleeps, nil)
	if _, err := Login(context.Background(), opts); err != nil {
		t.Fatalf("%v\n%s", err, o.String())
	}
	// 5 s, 10 s, Retry-After 2 s raised to the 5 s floor, Retry-After 30 s,
	// then the backoff (which doubles on every busy answer) at its 60 s cap.
	want := []time.Duration{5 * time.Second, 10 * time.Second, 5 * time.Second, 30 * time.Second, 60 * time.Second}
	if fmt.Sprint(sleeps) != fmt.Sprint(want) {
		t.Fatalf("waits %v, want %v", sleeps, want)
	}
	if n := strings.Count(o.String(), "Code from the email: "); n != 1 {
		t.Fatalf("asked for %d codes, want 1:\n%s", n, o.String())
	}
	if e.gw.VerifyCalls != 6 {
		t.Fatalf("verify called %d times, want 6", e.gw.VerifyCalls)
	}
	if !strings.Contains(o.String(), "The sign-in service is busy; trying again in 5 seconds...") {
		t.Fatalf("no busy message:\n%s", o.String())
	}
}

// If the code was used up during a busy answer, the retry is refused like a
// wrong code; the CLI then says a new code is needed rather than inviting the
// same code again.
func TestVerifyBusyCodeUsedUpPointsAtNewCode(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	e.gw.VerifyBusy = []fakegw.Busy{{Status: 503}}
	e.gw.BusyAfterUse = true
	var sleeps []time.Duration
	var o out
	opts := Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}}
	opts.sleep = noWait(&sleeps, nil)
	if _, err := Login(context.Background(), opts); err == nil {
		t.Fatal("signed in with a used-up code")
	}
	if !strings.Contains(o.String(), "press Ctrl-C and run `acog login` again for a new code") {
		t.Fatalf("no new-code hint:\n%s", o.String())
	}
}

// Without Retry-After the waits are 5, 10, 20, 40, then 60 s at most; the CLI
// gives up once about two minutes would be spent.
func TestVerifyBusyGivesUpAfterAboutTwoMinutes(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	for i := 0; i < 20; i++ {
		e.gw.VerifyBusy = append(e.gw.VerifyBusy, fakegw.Busy{Status: 503})
	}
	var sleeps []time.Duration
	opts := Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &out{},
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}}
	opts.sleep = noWait(&sleeps, nil)
	_, err := Login(context.Background(), opts)
	if err == nil || err.Error() != "the sign-in service is busy; try again in a minute, or run `acog login --device`" {
		t.Fatalf("got %v", err)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second}
	if fmt.Sprint(sleeps) != fmt.Sprint(want) {
		t.Fatalf("waits %v, want %v", sleeps, want)
	}
	var total time.Duration
	for _, d := range sleeps {
		total += d
	}
	if total > 2*time.Minute {
		t.Fatalf("waited %v, more than two minutes", total)
	}
	if _, err := e.store.Get(tokens.RefreshItem("p")); err == nil {
		t.Fatal("a failed sign-in stored credentials")
	}
}

// A Retry-After longer than the remaining time ends the sign-in at once
// instead of retrying early (WorkOS throttling answers 60 s).
func TestVerifyBusyNeverRetriesBeforeRetryAfter(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	e.gw.VerifyBusy = []fakegw.Busy{{Status: 503, RetryAfter: 60}, {Status: 503, RetryAfter: 60}, {Status: 503, RetryAfter: 60}}
	var sleeps []time.Duration
	opts := Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &out{},
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}}
	opts.sleep = noWait(&sleeps, nil)
	_, err := Login(context.Background(), opts)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	if fmt.Sprint(sleeps) != fmt.Sprint([]time.Duration{time.Minute, time.Minute}) {
		t.Fatalf("waits %v, want two of 60 s", sleeps)
	}
	if e.gw.VerifyCalls != 3 {
		t.Fatalf("verify called %d times, want 3", e.gw.VerifyCalls)
	}
}

// An unknown address gets the same answer as a known one; every code is then
// refused, and the CLI stops after the gateway's attempt limit.
func TestUnknownEmailIndistinguishableAndAttemptsCapped(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	var known, unknown out
	_, _ = Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &known})
	var ans []func() string
	for i := 0; i < 8; i++ {
		ans = append(ans, typed("123456"))
	}
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: "nobody@example.com",
		Out: &unknown, In: &terminal{answers: ans}})
	if err == nil || !strings.Contains(err.Error(), "too many wrong codes") {
		t.Fatalf("want too many wrong codes, got %v", err)
	}
	if strings.Count(unknown.String(), "Code from the email: ") != maxWrong {
		t.Fatalf("asked %d times, want %d", strings.Count(unknown.String(), "Code from the email: "), maxWrong)
	}
	first := func(s string) string { return strings.SplitN(s, "\n", 2)[0] }
	if strings.ReplaceAll(first(known.String()), devEmail, "X") != strings.ReplaceAll(first(unknown.String()), "nobody@example.com", "X") {
		t.Fatalf("known and unknown addresses are told different things:\n%q\n%q", first(known.String()), first(unknown.String()))
	}
	if _, err := e.store.Get(tokens.RefreshItem("p")); err == nil {
		t.Fatal("a refused sign-in stored a refresh token")
	}
}

func TestSecondFactorAsked(t *testing.T) {
	e := setup(t)
	a := singleOrg()
	a.TOTP = "246810"
	e.gw.AddAccount(devEmail, a)
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail), typed("111111"), typed("246 810")}}})
	if err != nil {
		t.Fatal(err)
	}
	text := o.String()
	if strings.Count(text, "Code from your authenticator app: ") != 2 || !strings.Contains(text, "That authenticator code was not accepted.") {
		t.Fatalf("second factor not handled:\n%s", text)
	}
}

// Wrong email and authenticator codes share the gateway's 5 attempts.
func TestWrongAnswersShareOneBudget(t *testing.T) {
	e := setup(t)
	a := singleOrg()
	a.TOTP = "246810"
	e.gw.AddAccount(devEmail, a)
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{typed("000000"), mailed(e.gw, devEmail),
			typed("111111"), typed("222222"), typed("333333"), typed("444444"), typed("246810")}}})
	if err == nil || err.Error() != "too many wrong codes: run `acog login` again for a new code" {
		t.Fatalf("got %v", err)
	}
	if n := strings.Count(o.String(), "Code from your authenticator app: "); n != 4 {
		t.Fatalf("asked for %d authenticator codes, want 4 (1 wrong email code + 4 wrong = 5):\n%s", n, o.String())
	}
}

// The gateway's own "too many attempts" ends the login at once, even when
// this CLI has counted fewer refusals (for example after a resumed attempt).
func TestGatewayTooManyAttemptsStopsAtOnce(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/login/email") {
			_, _ = io.WriteString(w, `{"login_id":"lgn_x","expires_in":600}`)
			return
		}
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"too many attempts; request a new code"}`)
	}))
	defer gw.Close()
	st := secrets.Files{Dir: t.TempDir()}
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: gwclient.New(gw.URL, "t"), Store: st, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{typed("123456"), typed("654321")}}})
	if err == nil || !strings.Contains(err.Error(), "too many wrong codes") || strings.Count(o.String(), "Code from the email: ") != 1 {
		t.Fatalf("err %v; output:\n%s", err, o.String())
	}
}

// Wrong codes spread over many logins pause email sign-in for the address:
// the CLI stops at once, offers no other code, and points at --device.
func TestEmailLoginPausedAfterManyWrongCodes(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, singleOrg())
	const paused = "Email sign-in is paused for this address; run `acog login --device`"
	wrongs := func() []func() string {
		return []func() string{typed("000001"), typed("000002"), typed("000003"), typed("000004"), typed("000005")}
	}
	for i := 0; i < 3; i++ {
		_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail,
			Out: &out{}, In: &terminal{answers: wrongs()}})
		if err == nil || !strings.Contains(err.Error(), "too many wrong codes") {
			t.Fatalf("login %d: got %v", i+1, err)
		}
	}
	// The 20th wrong code pauses the address.
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail,
		Out: &out{}, In: &terminal{answers: wrongs()}})
	if err == nil || err.Error() != paused {
		t.Fatalf("20th wrong code: got %v", err)
	}
	// A later sign-in is refused even with the right code, and no second code is asked for.
	var o out
	_, err = Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail), mailed(e.gw, devEmail)}}})
	if err == nil || err.Error() != paused {
		t.Fatalf("after pause: got %v", err)
	}
	if n := strings.Count(o.String(), "Code from the email: "); n != 1 {
		t.Fatalf("asked for %d codes after the pause, want 1:\n%s", n, o.String())
	}
	if _, err := e.store.Get(tokens.RefreshItem("p")); err == nil {
		t.Fatal("a paused sign-in stored credentials")
	}
}

func threeOrgs() *fakegw.Account {
	return &fakegw.Account{Memberships: []fakegw.Membership{
		{OrgID: "org_a", OrgName: "Alpha", CanUse: true},
		{OrgID: "org_b", OrgName: "Beta", CanUse: true},
		{OrgID: "org_c", OrgName: "Gamma", CanUse: false, Reason: "You don't have gateway access in this organization"},
	}}
}

func TestOrganizationChosen(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, threeOrgs())
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail), typed("3"), typed("2")}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := fakegw.Get(e.gw, func(s *fakegw.Server) string { return s.LoginOrg }); got != "org_b" {
		t.Fatalf("signed in to %q, want org_b", got)
	}
	text := o.String()
	for _, want := range []string{"1. Alpha (org_a)", "2. Beta (org_b)", "Gamma (org_c): You don't have gateway access in this organization", "Type a number from the list."} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
}

func TestOrganizationGivenUpFront(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, threeOrgs())
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, OrgID: "org_a", Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := fakegw.Get(e.gw, func(s *fakegw.Server) string { return s.LoginOrg }); got != "org_a" || strings.Contains(o.String(), "Organization [") {
		t.Fatalf("org %q; output:\n%s", got, o.String())
	}
}

func TestOrganizationGivenButNotUsable(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, threeOrgs())
	var o out
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, OrgID: "org_c", Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail), typed("org_a")}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.String(), "Organization org_c is not one you can sign in to here.") {
		t.Fatalf("output:\n%s", o.String())
	}
}

func TestNoUsableOrganization(t *testing.T) {
	e := setup(t)
	e.gw.AddAccount(devEmail, &fakegw.Account{Memberships: []fakegw.Membership{{OrgID: "org_c", OrgName: "Gamma\x1b[31m", Reason: "You don't have gateway access in this organization"}}})
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: io.Discard,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}})
	if err == nil || !strings.Contains(err.Error(), "none of your organizations allows gateway access: Gamma") ||
		!strings.Contains(err.Error(), "You don't have gateway access in this organization") {
		t.Fatalf("got %v", err)
	}
	if strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatal("server text printed with a terminal escape")
	}
}

func TestNoAnswerFailsClearly(t *testing.T) {
	e := setup(t)
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Out: io.Discard})
	if !errors.Is(err, ErrNoInput) {
		t.Fatalf("got %v", err)
	}
}

func TestStartRateLimited(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.LoginRateLimited = true })
	_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "could not start sign-in: gateway answered 429") || !strings.Contains(err.Error(), "retry after 30s") {
		t.Fatalf("got %v", err)
	}
}

func TestEmailLoginWithDPoPNonce(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.RequireNonce = true })
	e.login(t)
}

// SSO organizations cannot sign in with an email code: the CLI switches to
// the device flow with the same device key, and never opens a browser.
func TestSSOSwitchesToDeviceFlow(t *testing.T) {
	e := setup(t)
	a := singleOrg()
	a.SSO = true
	e.gw.AddAccount(devEmail, a)
	var o out
	var sleeps []time.Duration
	opts := Options{Profile: "p", Client: e.cl, Store: e.store, Email: devEmail, Out: &o,
		In: &terminal{answers: []func() string{mailed(e.gw, devEmail)}}}
	opts.sleep = noWait(&sleeps, func() { e.gw.ApproveDevice(e.gw.LastUserCode(), "org_test") })
	if _, err := Login(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	text := o.String()
	for _, want := range []string{"Your account finishes signing in on a web page (for example, your organization uses SSO). Continuing with device sign-in.", e.gw.GatewayURL() + "/device",
		"and enter the code:  " + e.gw.LastUserCode(), "Only approve this code on the page if you started this sign-in yourself."} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("refresh after SSO sign-in: %v", err)
	}
}

// A gateway without email sign-in (self-host) answers sso_required for every
// address before any code is sent; the CLI goes straight to device sign-in.
func TestNoEmailSignInGoesToDeviceFlow(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.NoEmailLogin = true })
	var o out
	var sleeps []time.Duration
	opts := Options{Profile: "p", Client: e.cl, Store: e.store, Email: "anyone@example.com", Out: &o}
	opts.sleep = noWait(&sleeps, func() { e.gw.ApproveDevice(e.gw.LastUserCode(), "org_test") })
	if _, err := Login(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	text := o.String()
	if !strings.Contains(text, "This gateway signs in on a web page. Continuing with device sign-in.") ||
		strings.Contains(text, "Code from the email") || strings.Contains(text, "is on its way") {
		t.Fatalf("output:\n%s", text)
	}
}

func deviceOpts(e *env, o io.Writer) Options {
	return Options{Profile: "p", Client: e.cl, Store: e.store, Device: true, Out: o}
}

func TestDeviceFlowApprovedAfterPending(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.DeviceInterval = 2 })
	var sleeps []time.Duration
	polls := 0
	o := deviceOpts(e, io.Discard)
	o.sleep = noWait(&sleeps, func() {
		polls++
		if polls == 3 {
			e.gw.ApproveDevice(e.gw.LastUserCode(), "org_test")
		}
	})
	if _, err := Login(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got := fakegw.Get(e.gw, func(s *fakegw.Server) int { return s.DevicePolls }); got != 3 {
		t.Fatalf("polled %d times, want 3", got)
	}
	for _, d := range sleeps {
		if d != 2*time.Second {
			t.Fatalf("did not wait the announced interval: %v", sleeps)
		}
	}
	if got := e.gw.DeviceKeyStorage(); got != "file" {
		t.Fatalf("device key_storage %q", got)
	}
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("refresh after device sign-in: %v", err)
	}
}

func TestDeviceFlowSlowDownWidensInterval(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.SlowDownNext = true })
	var sleeps []time.Duration
	polls := 0
	o := deviceOpts(e, io.Discard)
	o.sleep = noWait(&sleeps, func() {
		polls++
		if polls == 2 {
			e.gw.ApproveDevice(e.gw.LastUserCode(), "org_test")
		}
	})
	if _, err := Login(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(sleeps) != 2 || sleeps[0] != 5*time.Second || sleeps[1] != 10*time.Second {
		t.Fatalf("want 5s (default) then 10s after slow_down, got %v", sleeps)
	}
}

func TestDeviceFlowDeniedAndExpired(t *testing.T) {
	for name, act := range map[string]func(*fakegw.Server){
		"the sign-in was not approved: it was denied on the approval page, or the sign-in there did not finish as you in the organization you picked": func(g *fakegw.Server) { g.DenyDevice(g.LastUserCode()) },
		"the sign-in was not approved: it was denied on the approval page, or the sign-in there did not finish as you in the organization you picked (gateway: the sign-in finished in another organization)": func(g *fakegw.Server) {
			g.DenyReason = "the sign-in finished in another organization"
			g.DenyDevice(g.LastUserCode())
		},
		"the code expired before it was approved: run `acog login` again": func(g *fakegw.Server) { g.ExpireDevices() },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			var sleeps []time.Duration
			o := deviceOpts(e, io.Discard)
			o.sleep = noWait(&sleeps, func() { act(e.gw) })
			_, err := Login(context.Background(), o)
			if err == nil || err.Error() != name {
				t.Fatalf("got %v", err)
			}
			if _, err := e.store.Get(tokens.RefreshItem("p")); err == nil {
				t.Fatal("refused sign-in stored a refresh token")
			}
		})
	}
}

func TestDeviceFlowCancelled(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	var sleeps []time.Duration
	o := deviceOpts(e, io.Discard)
	o.sleep = noWait(&sleeps, cancel)
	if _, err := Login(ctx, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

// The device code is bound to the key that started the flow: another key
// cannot redeem an approved code.
func TestDeviceCodeBoundToKey(t *testing.T) {
	e := setup(t)
	k1, _ := jose.GenerateKey()
	k2, _ := jose.GenerateKey()
	a, err := e.cl.StartDeviceLogin(context.Background(), gwclient.NewDPoP(k1), "file")
	if err != nil {
		t.Fatal(err)
	}
	e.gw.ApproveDevice(a.UserCode, "org_test")
	if _, err := e.cl.PollDeviceLogin(context.Background(), gwclient.NewDPoP(k2), a.DeviceCode); !gwclient.IsCode(err, "invalid_dpop_proof") {
		t.Fatalf("another key redeemed the device code: %v", err)
	}
	if _, err := e.cl.PollDeviceLogin(context.Background(), gwclient.NewDPoP(k1), a.DeviceCode); err != nil {
		t.Fatalf("the starting key could not redeem: %v", err)
	}
}

func TestDeviceFlowOutputNeverOpensABrowser(t *testing.T) {
	e := setup(t)
	var o out
	var sleeps []time.Duration
	opts := deviceOpts(e, &o)
	opts.sleep = noWait(&sleeps, func() { e.gw.ApproveDevice(e.gw.LastUserCode(), "org_test") })
	if _, err := Login(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	text := o.String()
	if strings.Contains(strings.ToLower(text), "opening") || !strings.Contains(text, "on any device (a phone is fine)") ||
		!strings.Contains(text, "?user_code=") {
		t.Fatalf("output:\n%s", text)
	}
}

func TestLoginWithDPoPNonce(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.RequireNonce = true })
	e.login(t)
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("refresh with nonce: %v", err)
	}
}

// Scenario 19: a lost refresh response is retried with the same refresh token
// and succeeds without revoking the grant.
func TestScenario19_LostRefreshResponse(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.gw.Set(func(s *fakegw.Server) { s.DropNextTokenResponse = true })
	m := &tokens.Manager{Profile: "p", Dirs: e.dirs, Client: e.cl,
		Fetcher: &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.Get(ctx); err != nil {
		t.Fatalf("lost response not recovered: %v", err)
	}
	for _, id := range e.gw.GrantIDs() {
		if e.gw.GrantRevoked(id) {
			t.Fatal("lost-response retry revoked the grant")
		}
	}
}

// Scenario 20: a stolen previous refresh token presented from another device
// is refused and the reuse deletes the grant.
func TestScenario20_StolenPreviousRefreshToken(t *testing.T) {
	e := setup(t)
	e.login(t)
	stolen, _ := e.store.Get(tokens.RefreshItem("p"))
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	attackerKey, _ := jose.GenerateKey()
	_, err := e.cl.Refresh(context.Background(), gwclient.NewDPoP(attackerKey), string(stolen))
	if !gwclient.IsCode(err, "invalid_grant") {
		t.Fatalf("stolen refresh token not refused: %v", err)
	}
	ids := e.gw.GrantIDs()
	if len(ids) != 1 || !e.gw.GrantRevoked(ids[0]) {
		t.Fatal("reuse did not delete the grant")
	}
	if _, err := f.Fetch(context.Background()); err == nil {
		t.Fatal("victim's refresh still works after the grant was deleted")
	}
}

func TestLogoutRevokesAndDeletes(t *testing.T) {
	e := setup(t)
	e.login(t)
	ok, err := Logout(context.Background(), "p", "test", e.store, "")
	if err != nil || !ok {
		t.Fatalf("logout: confirmed=%v err=%v", ok, err)
	}
	ids := e.gw.GrantIDs()
	if len(ids) != 1 || !e.gw.GrantRevoked(ids[0]) {
		t.Fatal("grant not revoked server-side")
	}
	if _, err := e.store.Get(tokens.RefreshItem("p")); err == nil {
		t.Fatal("refresh token left behind")
	}
	if _, err := e.store.Get(tokens.DeviceKeyItem("p")); err == nil {
		t.Fatal("device key left behind")
	}
	// logout when signed out is not an error
	if _, err := Logout(context.Background(), "p", "test", e.store, ""); err != nil {
		t.Fatal(err)
	}
}

func TestReLoginRevokesPreviousGrant(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.login(t)
	revoked := 0
	for _, id := range e.gw.GrantIDs() {
		if e.gw.GrantRevoked(id) {
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatalf("want the replaced grant revoked, got %d revoked of %d", revoked, len(e.gw.GrantIDs()))
	}
}
