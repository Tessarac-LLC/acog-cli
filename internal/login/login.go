// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package login implements developer sign-in from the terminal. Nothing opens
// a browser on this machine:
//
//   - by default the user types their email, the code the identity provider
//     emails them, a TOTP code if their account has a second factor, and picks
//     an organization if they belong to more than one;
//   - organizations that enforce SSO, and `acog login --device`, use the
//     RFC 8628 device authorization grant: the CLI prints a URL and a short
//     code, and the user approves on any device.
//
// Either way the grant is bound to a fresh DPoP device key (RFC 9449) and the
// result is a refresh token for first-party client "acog-cli".
package login

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

// Options configure one sign-in.
type Options struct {
	Profile string
	Client  *gwclient.Client
	Store   secrets.Store
	// Email is the account's address; empty means ask.
	Email string
	// OrgID picks the organization up front; empty means ask if there is a choice.
	OrgID string
	// Device skips the email code and uses the device flow.
	Device bool
	// In is where answers are read (the terminal); Out is where questions and
	// progress are written (stderr). Nothing secret is ever written to Out.
	In  io.Reader
	Out io.Writer
	// FallbackDir is the sign-in fallback directory (tokens.SigninFallbackDir):
	// the replaced grant is revoked with the live token found there, and the
	// old files are deleted.
	FallbackDir string
	// Lock runs f holding the profile lock, so storing the new sign-in never
	// interleaves with a refresher (one refresher per profile). nil runs f
	// directly (tests that do not exercise the race).
	Lock func(f func() error) error
	// sleep waits between device-flow polls; tests replace it.
	sleep func(context.Context, time.Duration) error
}

// The gateway refuses a login after 5 wrong answers (email and authenticator
// codes together); maxTypos bounds re-asking after input that is not a code.
const (
	maxWrong = 5
	maxTypos = 5
)

func withLock(lock func(func() error) error, f func() error) error {
	if lock == nil {
		return f()
	}
	return lock(f)
}

// ErrNoInput is returned when a question gets no answer (stdin closed).
var ErrNoInput = errors.New("no answer on standard input: run `acog login` in a terminal, or pass --email and type the code when asked (or use --device)")

type prompter struct {
	r   *bufio.Reader
	out io.Writer
}

// ask writes the question and reads one line. The answer is trimmed.
func (p *prompter) ask(q string) (string, error) {
	if p.out != nil {
		fmt.Fprint(p.out, q)
	}
	line, err := p.r.ReadString('\n')
	line = strings.TrimSpace(line)
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		if errors.Is(err, io.EOF) {
			return "", ErrNoInput
		}
		return "", err
	}
	return line, nil
}

func (o *Options) say(format string, args ...any) {
	if o.Out != nil {
		fmt.Fprintf(o.Out, format, args...)
	}
}

// digits keeps a typed code's digits ("123 456" and "123-456" are accepted).
func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if r != ' ' && r != '-' {
			return ""
		}
	}
	return b.String()
}

func validEmail(s string) bool {
	at := strings.LastIndexByte(s, '@')
	return at > 0 && at < len(s)-1 && len(s) <= 320 && !strings.ContainsAny(s, " \t\r\n<>")
}

// Login signs in and stores the device key and refresh token.
func Login(ctx context.Context, o Options) (*gwclient.TokenResponse, error) {
	if o.sleep == nil {
		o.sleep = sleepCtx
	}
	key, err := jose.GenerateKey()
	if err != nil {
		return nil, err
	}
	dpop := gwclient.NewDPoP(key)
	p := &prompter{r: bufio.NewReader(orEmpty(o.In)), out: o.Out}

	var t *gwclient.TokenResponse
	if o.Device {
		t, err = deviceLogin(ctx, &o, dpop)
	} else {
		t, err = emailLogin(ctx, &o, p, dpop)
	}
	if err != nil {
		return nil, err
	}
	if err := storeSignin(ctx, &o, key, dpop, t); err != nil {
		return nil, err
	}
	return t, nil
}

// Waits between verify attempts the gateway could not evaluate (503, 429).
// The gateway gives each network only a few such attempts, shared by every
// user behind the same address, so the CLI never retries faster than every
// minBusyWait, follows Retry-After, backs off exponentially without it, and
// gives up after about busyBudget.
const (
	minBusyWait = 5 * time.Second
	maxBusyWait = 60 * time.Second
	busyBudget  = 2 * time.Minute
)

// ErrBusy ends a sign-in the gateway could not evaluate for about two minutes.
var ErrBusy = errors.New("the sign-in service is busy; try again in a minute, or run `acog login --device`")

type busyWait struct {
	next, waited time.Duration
}

func (b *busyWait) wait(ctx context.Context, o *Options, retryAfter time.Duration) error {
	if b.next == 0 {
		b.next = minBusyWait
	}
	// Retry-After is honoured as given (never shortened); without it the
	// wait doubles from minBusyWait up to maxBusyWait.
	d := b.next
	if retryAfter > 0 {
		d = max(retryAfter, minBusyWait)
	}
	b.next = min(b.next*2, maxBusyWait)
	if b.waited+d > busyBudget {
		return ErrBusy
	}
	b.waited += d
	o.say("The sign-in service is busy; trying again in %d seconds...\n", int(d/time.Second))
	return o.sleep(ctx, d)
}

func orEmpty(r io.Reader) io.Reader {
	if r == nil {
		return strings.NewReader("")
	}
	return r
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func emailLogin(ctx context.Context, o *Options, p *prompter, dpop *gwclient.DPoP) (*gwclient.TokenResponse, error) {
	email := strings.TrimSpace(o.Email)
	for tries := 0; !validEmail(email); tries++ {
		if email != "" {
			o.say("%q is not an email address.\n", gwclient.Clean(email))
		}
		if tries == 3 {
			return nil, errors.New("no valid email address given")
		}
		var err error
		if email, err = p.ask("Email: "); err != nil {
			return nil, err
		}
	}
	start, err := o.Client.StartEmailLogin(ctx, email)
	if gwclient.IsCode(err, "sso_required") {
		// The gateway has no email sign-in (for example a self-hosted
		// installation): every address gets this answer.
		o.say("This gateway signs in on a web page. Continuing with device sign-in.\n")
		return deviceLogin(ctx, o, dpop)
	}
	if err != nil {
		return nil, fmt.Errorf("could not start sign-in: %w", err)
	}
	mins := (start.ExpiresIn + 59) / 60
	if mins <= 0 {
		mins = 10
	}
	o.say("If %s has an ACOG account, a 6-digit sign-in code is on its way (valid %d minutes).\n", email, mins)

	req := gwclient.VerifyRequest{LoginID: start.LoginID, OrgID: o.OrgID, KeyStorage: o.Store.Kind()}
	// ask reads a code of the allowed lengths, re-asking after a typo; typos
	// are not sent, so they do not use up the gateway's attempts.
	ask := func(q, hint string, ok func(int) bool) (string, error) {
		for typos := 0; typos < maxTypos; typos++ {
			a, err := p.ask(q)
			if err != nil {
				return "", err
			}
			if c := digits(a); ok(len(c)) {
				return c, nil
			}
			o.say("%s\n", hint)
		}
		return "", errors.New("no code entered: run `acog login` again")
	}
	askCode := func() (err error) {
		req.Code, err = ask("Code from the email: ", "The code is the 6 digits in the email.", func(n int) bool { return n >= 6 && n <= 10 })
		return err
	}
	askTOTP := func() (err error) {
		req.TOTPCode, err = ask("Code from your authenticator app: ", "The authenticator code is 6 digits.", func(n int) bool { return n == 6 || n == 8 })
		return err
	}
	if err := askCode(); err != nil {
		return nil, err
	}
	// The gateway allows maxWrong refused answers per login, email and
	// authenticator codes together; after that the login is dead.
	wrong := 0
	busy := &busyWait{}
	for {
		t, err := o.Client.VerifyEmailLogin(ctx, dpop, req)
		if err == nil {
			return t, nil
		}
		var lr *gwclient.LoginRefusal
		if !errors.As(err, &lr) {
			return nil, fmt.Errorf("sign-in failed: %w", err)
		}
		if lr.Err.Status == 503 || lr.Err.Status == 429 {
			// The code was not checked (the identity service is unavailable or
			// throttled, or too many guesses for this address are in flight),
			// so the same answer is sent again after a wait.
			if err := busy.wait(ctx, o, lr.Err.RetryAfter); err != nil {
				return nil, err
			}
			continue
		}
		switch lr.Err.Code {
		case "mfa_required":
			if err := askTOTP(); err != nil {
				return nil, err
			}
		case "org_selection_required":
			org, err := chooseOrg(o, p, lr.Memberships, req.OrgID)
			if err != nil {
				return nil, err
			}
			req.OrgID = org
		case "sso_required":
			// SSO, an organization that does not allow email codes, a second
			// factor other than TOTP, or a step such as enrolling MFA: the
			// console's own sign-in on the approval page handles each.
			o.say("Your account finishes signing in on a web page (for example, your organization uses SSO). Continuing with device sign-in.\n")
			return deviceLogin(ctx, o, dpop)
		case "email_login_paused":
			// Too many wrong codes for this address across sign-ins: the
			// gateway stops email codes for it, so offering another would
			// only fail. Device sign-in still works.
			return nil, errors.New("Email sign-in is paused for this address; run `acog login --device`")
		case "invalid_grant":
			wrong++
			if wrong >= maxWrong || strings.Contains(lr.Err.Description, "too many attempts") {
				return nil, errors.New("too many wrong codes: run `acog login` again for a new code")
			}
			if req.TOTPCode != "" {
				// The gateway asked for a second factor only after accepting the
				// email code, so a refusal now is the authenticator code (or the
				// login expired, which the next answer reveals).
				o.say("That authenticator code was not accepted.\n")
				if err := askTOTP(); err != nil {
					return nil, err
				}
				continue
			}
			if busy.waited > 0 {
				// After a busy answer the gateway may have used the code up
				// (codes are single use) without recording it: typing it
				// again cannot work.
				o.say("That code is wrong or has expired, or was used up while the service was busy. If you typed it correctly, press Ctrl-C and run `acog login` again for a new code.\n")
			} else {
				o.say("That code is wrong or has expired. If you got more than one email, use the code in the newest one.\n")
			}
			if err := askCode(); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("sign-in failed: %w", err)
		}
	}
}

// chooseOrg asks which organization to sign in to. Only organizations the
// user may use the gateway with can be picked; the others are listed with the
// gateway's reason.
func chooseOrg(o *Options, p *prompter, ms []gwclient.Membership, asked string) (string, error) {
	var usable []gwclient.Membership
	for _, m := range ms {
		if m.CanUse && m.OrgID != "" {
			usable = append(usable, m)
		}
	}
	if asked != "" {
		o.say("Organization %s is not one you can sign in to here.\n", gwclient.Clean(asked))
	}
	if len(usable) == 0 {
		var why []string
		for _, m := range ms {
			why = append(why, fmt.Sprintf("%s (%s): %s", m.OrgName, m.OrgID, orText(m.Reason, "no gateway access")))
		}
		if len(why) == 0 {
			return "", errors.New("your account belongs to no organization with gateway access")
		}
		return "", errors.New("none of your organizations allows gateway access: " + strings.Join(why, "; "))
	}
	if len(usable) == 1 && asked == "" {
		return usable[0].OrgID, nil
	}
	o.say("Your account belongs to more than one organization:\n")
	for i, m := range usable {
		o.say("  %d. %s (%s)\n", i+1, m.OrgName, m.OrgID)
	}
	for _, m := range ms {
		if !m.CanUse {
			o.say("     %s (%s): %s\n", m.OrgName, m.OrgID, orText(m.Reason, "no gateway access"))
		}
	}
	for tries := 0; tries < 3; tries++ {
		a, err := p.ask(fmt.Sprintf("Organization [1-%d]: ", len(usable)))
		if err != nil {
			return "", err
		}
		if n, err := strconv.Atoi(a); err == nil && n >= 1 && n <= len(usable) {
			return usable[n-1].OrgID, nil
		}
		for _, m := range usable {
			if a == m.OrgID {
				return a, nil
			}
		}
		o.say("Type a number from the list.\n")
	}
	return "", errors.New("no organization chosen")
}

func orText(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func deviceLogin(ctx context.Context, o *Options, dpop *gwclient.DPoP) (*gwclient.TokenResponse, error) {
	a, err := o.Client.StartDeviceLogin(ctx, dpop, o.Store.Kind())
	if err != nil {
		return nil, fmt.Errorf("could not start device sign-in: %w", err)
	}
	o.say("To sign in, open this page on any device (a phone is fine):\n\n  %s\n\nand enter the code:  %s\n\n", a.VerificationURI, a.UserCode)
	if a.VerificationURIComplete != "" {
		o.say("Or open %s\n\n", a.VerificationURIComplete)
	}
	o.say("Only approve this code on the page if you started this sign-in yourself.\nWaiting for approval (the code expires in %d minutes)...\n", (a.ExpiresIn+59)/60)
	interval := time.Duration(a.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(a.ExpiresIn) * time.Second)
	for {
		if err := o.sleep(ctx, interval); err != nil {
			return nil, err
		}
		t, err := o.Client.PollDeviceLogin(ctx, dpop, a.DeviceCode)
		if err == nil {
			return t, nil
		}
		switch {
		case gwclient.IsCode(err, "authorization_pending"):
		case gwclient.IsCode(err, "slow_down"):
			interval += 5 * time.Second
		case gwclient.IsCode(err, "access_denied"):
			return nil, deviceDenied(err)
		case gwclient.IsCode(err, "expired_token"):
			return nil, errors.New("the code expired before it was approved: run `acog login` again")
		case gwclient.Retryable(err):
			// A transient failure: keep polling until the code expires.
		default:
			return nil, fmt.Errorf("device sign-in failed: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the code expired before it was approved: run `acog login` again")
		}
	}
}

// storeSignin stores the new sign-in under the profile lock, replacing (and
// revoking) the previous one.
func storeSignin(ctx context.Context, o *Options, key *ecdsa.PrivateKey, dpop *gwclient.DPoP, t *gwclient.TokenResponse) error {
	pemKey, err := jose.MarshalPrivateKey(key)
	if err != nil {
		return err
	}
	stored := false // whether the locked store phase ran (and may have changed state)
	err = withLock(o.Lock, func() error {
		stored = true
		// Best effort: end the grant this login replaces, at the gateway that
		// issued it, with its own device key.
		if old := tokens.LiveRefreshToken(o.Store, o.Profile, o.FallbackDir); old != "" {
			oldGW, gerr := o.Store.Get(tokens.GatewayItem(o.Profile))
			ok, kerr := tokens.LoadDeviceKey(o.Store, o.Profile)
			if gerr == nil && kerr == nil {
				rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				_ = gwclient.New(string(oldGW), o.Client.UserAgent).Revoke(rctx, gwclient.NewDPoP(ok), old)
				cancel()
			}
		}
		if err := tokens.ClearFallback(o.FallbackDir, o.Profile); err != nil {
			return fmt.Errorf("delete the old sign-in's fallback token: %w", err)
		}
		// The gateway binding is removed first and written last: if any write
		// below fails, the profile reads as signed out instead of pairing the
		// new grant's credentials with the old gateway.
		if err := o.Store.Delete(tokens.GatewayItem(o.Profile)); err != nil {
			return fmt.Errorf("clear sign-in gateway in %s: %w", o.Store.Location(), err)
		}
		if err := o.Store.Set(tokens.DeviceKeyItem(o.Profile), pemKey); err != nil {
			return fmt.Errorf("store device key in %s: %w", o.Store.Location(), err)
		}
		if err := o.Store.Set(tokens.RefreshItem(o.Profile), []byte(t.RefreshToken)); err != nil {
			return fmt.Errorf("store refresh token in %s: %w", o.Store.Location(), err)
		}
		if err := o.Store.Set(tokens.GatewayItem(o.Profile), []byte(o.Client.Base)); err != nil {
			return fmt.Errorf("store sign-in gateway in %s: %w", o.Store.Location(), err)
		}
		return nil
	})
	if err != nil {
		// The new grant could not be stored: end it rather than leave it live
		// and unreachable for its lifetime.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = o.Client.Revoke(rctx, dpop, t.RefreshToken)
		cancel()
		if stored {
			// The store phase ran and may have half-written the new sign-in:
			// remove it. If the lock was never taken, nothing was touched and
			// the existing sign-in stays as it was.
			for _, item := range []string{tokens.RefreshItem(o.Profile), tokens.DeviceKeyItem(o.Profile), tokens.GatewayItem(o.Profile)} {
				_ = o.Store.Delete(item)
			}
		}
		return err
	}
	return nil
}

// Logout revokes the grant server-side (best effort, at the gateway that
// issued it) and deletes local state. It reports whether the gateway accepted
// the revoke request. That does not prove the sign-in ended: RFC 7009 has the
// gateway answer 200 for unknown tokens too. Run it under the profile lock
// (see Options.Lock).
func Logout(ctx context.Context, profile, userAgent string, st secrets.Store, fallbackDir string) (bool, error) {
	told := false
	if rt := tokens.LiveRefreshToken(st, profile, fallbackDir); rt != "" {
		gw, gerr := st.Get(tokens.GatewayItem(profile))
		k, kerr := tokens.LoadDeviceKey(st, profile)
		if gerr == nil && kerr == nil {
			if gwclient.New(string(gw), userAgent).Revoke(ctx, gwclient.NewDPoP(k), rt) == nil {
				told = true
			}
		}
	}
	for _, item := range []string{tokens.RefreshItem(profile), tokens.DeviceKeyItem(profile), tokens.GatewayItem(profile)} {
		if err := st.Delete(item); err != nil {
			return told, fmt.Errorf("delete %s from %s: %w", item, st.Location(), err)
		}
	}
	if err := tokens.ClearFallback(fallbackDir, profile); err != nil {
		return told, fmt.Errorf("delete the fallback refresh token: %w", err)
	}
	return told, nil
}

// deviceDenied explains an access_denied poll. The gateway answers it both
// when someone pressed Deny and when the approval page's sign-in step did not
// finish as the approver in the chosen organization, so the message names
// both, plus the gateway's own reason when it gave one.
func deviceDenied(err error) error {
	msg := "the sign-in was not approved: it was denied on the approval page, or the sign-in there did not finish as you in the organization you picked"
	var e *gwclient.Error
	if errors.As(err, &e) && e.Description != "" {
		msg += " (gateway: " + e.Description + ")"
	}
	return errors.New(msg)
}
