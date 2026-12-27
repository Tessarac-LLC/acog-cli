// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package login

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

// browser follows the authorize redirect to the loopback callback, as a real
// browser would after the user approves.
func browser(t *testing.T) func(string) error {
	return func(u string) error {
		go func() {
			resp, err := http.Get(u)
			if err != nil {
				t.Errorf("browser: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
		return nil
	}
}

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

func (e *env) login(t *testing.T) *gwclient.TokenResponse {
	t.Helper()
	tok, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store,
		Resource: e.gw.GatewayURL(), OpenBrowser: browser(t), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestLoginStoresKeyAndRefreshAndRefreshRotates(t *testing.T) {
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
	if got := fakegw.Get(e.gw, func(s *fakegw.Server) string { return s.RedeemKeyStorage }); got != "file" {
		t.Fatalf("key_storage %q, want the gateway's value \"file\"", got)
	}
	f := &tokens.SigninFetcher{Profile: "p", Store: e.store, Client: e.cl}
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt2, _ := e.store.Get(tokens.RefreshItem("p"))
	if string(rt2) == string(rt1) {
		t.Fatal("refresh token was not rotated in storage")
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

func TestCallbackRefusesForgedStateAndForeignHost(t *testing.T) {
	e := setup(t)
	var authURL string
	got := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store,
			Resource: e.gw.GatewayURL(), Timeout: 5 * time.Second,
			OpenBrowser: func(u string) error { got <- u; return nil }})
		done <- err
	}()
	authURL = <-got
	u, _ := url.Parse(authURL)
	redirect := u.Query().Get("redirect_uri")
	// forged state
	resp, err := http.Get(redirect + "?code=x&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("forged state answered %d", resp.StatusCode)
	}
	// right state, but a DNS-rebound Host
	req, _ := http.NewRequest("GET", redirect+"?code=x&state="+u.Query().Get("state"), nil)
	req.Host = "evil.example:" + strings.Split(strings.TrimPrefix(redirect, "http://127.0.0.1:"), "/")[0]
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("foreign Host answered %d", resp.StatusCode)
	}
	// the genuine browser still completes the flow
	browser(t)(authURL)
	if err := <-done; err != nil {
		t.Fatalf("genuine sign-in failed after forged attempts: %v", err)
	}
}

func TestDeniedConsent(t *testing.T) {
	e := setup(t)
	done := make(chan error, 1)
	got := make(chan string, 1)
	go func() {
		_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store,
			Resource: e.gw.GatewayURL(), Timeout: 5 * time.Second,
			OpenBrowser: func(u string) error { got <- u; return nil }})
		done <- err
	}()
	u, _ := url.Parse(<-got)
	resp, err := http.Get(u.Query().Get("redirect_uri") + "?error=access_denied&state=" + u.Query().Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("denied consent: %v", err)
	}
	if _, err := e.store.Get(tokens.RefreshItem("p")); err == nil {
		t.Fatal("denied consent stored a refresh token")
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

func TestDeniedConsentDescriptionSanitized(t *testing.T) {
	e := setup(t)
	done := make(chan error, 1)
	got := make(chan string, 1)
	go func() {
		_, err := Login(context.Background(), Options{Profile: "p", Client: e.cl, Store: e.store,
			Resource: e.gw.GatewayURL(), Timeout: 5 * time.Second,
			OpenBrowser: func(u string) error { got <- u; return nil }})
		done <- err
	}()
	u, _ := url.Parse(<-got)
	resp, err := http.Get(u.Query().Get("redirect_uri") + "?error=access_denied&state=" + u.Query().Get("state") +
		"&error_description=" + url.QueryEscape("no\x1b[2Jway"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-done; err == nil || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("escape sequence reached the error: %q", err)
	}
}

// The authorization code is opaque: whatever the gateway returns (here with
// "_", "-" and characters that need URL escaping) goes back verbatim.
func TestAuthorizationCodeIsOpaque(t *testing.T) {
	e := setup(t)
	e.gw.Set(func(s *fakegw.Server) { s.CodeSuffix = "+/=%&?# " })
	if tok := e.login(t); !strings.HasPrefix(tok.AccessToken, "acog_fat_") {
		t.Fatal("no token")
	}
}
