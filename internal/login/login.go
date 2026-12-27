// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package login implements developer sign-in: OAuth 2.1
// authorization code + PKCE with a loopback redirect (RFC 8252), the code bound
// to a DPoP device key (RFC 9449 §10), first-party client "acog-cli".
package login

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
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
	// Resource is the protected resource (https://<host>/gateway).
	Resource string
	// OpenBrowser opens the authorization URL; nil means print only.
	OpenBrowser func(string) error
	Out         io.Writer
	Timeout     time.Duration
	// FallbackDir is the sign-in fallback directory (tokens.SigninFallbackDir):
	// the replaced grant is revoked with the live token found there, and the
	// old files are deleted.
	FallbackDir string
	// Lock runs f holding the profile lock, so storing the new sign-in never
	// interleaves with a refresher (one refresher per profile).
	// nil runs f directly (tests that do not exercise the race).
	Lock func(f func() error) error
}

func withLock(lock func(func() error) error, f func() error) error {
	if lock == nil {
		return f()
	}
	return lock(f)
}

type result struct {
	code string
	err  error
}

// Login runs the flow and stores the device key and refresh token.
func Login(ctx context.Context, o Options) (*gwclient.TokenResponse, error) {
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Minute
	}
	key, err := jose.GenerateKey()
	if err != nil {
		return nil, err
	}
	dpop := gwclient.NewDPoP(key)
	verifier := jose.RandomID(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := jose.B64().EncodeToString(sum[:])
	state := jose.RandomID(32)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("open loopback listener: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	redirectURI := "http://127.0.0.1:" + strconv.Itoa(port) + "/callback"
	hostOK := "127.0.0.1:" + strconv.Itoa(port)

	done := make(chan result, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			// Only the browser's redirect is accepted: GET /callback on the exact
			// loopback host (a DNS-rebound name would carry another Host).
			if r.Method != http.MethodGet || r.URL.Path != "/callback" || r.Host != hostOK {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			q := r.URL.Query()
			if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
				http.Error(w, "state mismatch: start again with `acog login`", http.StatusBadRequest)
				return
			}
			var res result
			if e := q.Get("error"); e != "" {
				msg := gwclient.Clean(q.Get("error_description"))
				if msg == "" {
					msg = gwclient.Clean(e)
				}
				res.err = fmt.Errorf("sign-in was not completed: %s", msg)
			} else if c := q.Get("code"); c != "" {
				res.code = c
			} else {
				res.err = errors.New("the redirect carried no authorization code")
			}
			msg := "Signed in. You can close this window and return to the terminal."
			if res.err != nil {
				msg = "Sign-in did not complete: " + res.err.Error()
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'")
			_, _ = io.WriteString(w, "<!doctype html><title>acog</title><p>"+html.EscapeString(msg)+"</p>")
			select {
			case done <- res:
			default:
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = srv.Shutdown(sctx)
		cancel()
	}()

	authURL := o.Client.Base + "/v1/federation/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {gwclient.ClientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"scope":                 {"gateway:proxy"},
		"resource":              {o.Resource},
		"dpop_jkt":              {dpop.Thumbprint()},
	}.Encode()
	if o.Out != nil {
		if o.OpenBrowser != nil {
			fmt.Fprintf(o.Out, "Opening your browser to sign in. If it does not open, visit:\n\n  %s\n\n", authURL)
		} else {
			// The redirect goes to this computer's loopback, so the URL must be opened here.
			fmt.Fprintf(o.Out, "To sign in, open this URL in a browser on this computer:\n\n  %s\n\n", authURL)
		}
	}
	if o.OpenBrowser != nil {
		if err := o.OpenBrowser(authURL); err != nil && o.Out != nil {
			fmt.Fprintf(o.Out, "(could not open a browser: %v)\n", err)
		}
	}

	var res result
	select {
	case res = <-done:
	case <-time.After(o.Timeout):
		return nil, errors.New("timed out waiting for the browser sign-in")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if res.err != nil {
		return nil, res.err
	}

	t, err := o.Client.RedeemCode(ctx, dpop, res.code, redirectURI, verifier, o.Resource, o.Store.Kind())
	if err != nil {
		return nil, err
	}

	pemKey, err := jose.MarshalPrivateKey(key)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	return t, nil
}

// Logout revokes the grant server-side (best effort, at the gateway that
// issued it) and deletes local state. It reports whether the server confirmed
// the revocation. Run it under the profile lock (see Options.Lock).
func Logout(ctx context.Context, profile, userAgent string, st secrets.Store, fallbackDir string) (bool, error) {
	confirmed := false
	if rt := tokens.LiveRefreshToken(st, profile, fallbackDir); rt != "" {
		gw, gerr := st.Get(tokens.GatewayItem(profile))
		k, kerr := tokens.LoadDeviceKey(st, profile)
		if gerr == nil && kerr == nil {
			if gwclient.New(string(gw), userAgent).Revoke(ctx, gwclient.NewDPoP(k), rt) == nil {
				confirmed = true
			}
		}
	}
	for _, item := range []string{tokens.RefreshItem(profile), tokens.DeviceKeyItem(profile), tokens.GatewayItem(profile)} {
		if err := st.Delete(item); err != nil {
			return confirmed, fmt.Errorf("delete %s from %s: %w", item, st.Location(), err)
		}
	}
	if err := tokens.ClearFallback(fallbackDir, profile); err != nil {
		return confirmed, fmt.Errorf("delete the fallback refresh token: %w", err)
	}
	return confirmed, nil
}

// OpenBrowser opens u with the platform's URL handler. The URL is passed as a
// single argument, never through a shell.
func OpenBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}
