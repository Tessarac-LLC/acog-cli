// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package gwclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/jose"
)

func server(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return New(ts.URL, "test")
}

func tokenJSON(access, typ string, exp int, refresh string) string {
	s := `{"access_token":"` + access + `","token_type":"` + typ + `","expires_in":` + itoa(exp)
	if refresh != "" {
		s += `,"refresh_token":"` + refresh + `"`
	}
	return s + "}"
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestExchangeValidatesResponse(t *testing.T) {
	cases := map[string]struct {
		body string
		ok   bool
	}{
		"good":            {tokenJSON("acog_fat_x", "Bearer", 300, ""), true},
		"lowercase type":  {tokenJSON("acog_fat_x", "bearer", 300, ""), true},
		"not acog":        {tokenJSON("sk-ant-x", "Bearer", 300, ""), false},
		"dpop type":       {tokenJSON("acog_fat_x", "DPoP", 300, ""), false},
		"zero expiry":     {tokenJSON("acog_fat_x", "Bearer", 0, ""), false},
		"negative expiry": {tokenJSON("acog_fat_x", "Bearer", -5, ""), false},
		"over a day":      {tokenJSON("acog_fat_x", "Bearer", 86401, ""), false},
		"exactly a day":   {tokenJSON("acog_fat_x", "Bearer", 86400, ""), true},
		"huge token":      {tokenJSON("acog_fat_"+strings.Repeat("a", 600), "Bearer", 300, ""), false},
		"not json":        {"<html>", false},
	}
	for name, c := range cases {
		cl := server(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(c.body)) })
		_, err := cl.ExchangeJWT(context.Background(), "a.b.c", "fdr_x", "org_x")
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestNeverFollowsRedirects(t *testing.T) {
	var hit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) }))
	defer target.Close()
	cl := server(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	})
	if _, err := cl.ExchangeJWT(context.Background(), "a.b.c", "fdr_x", "org_x"); err == nil {
		t.Fatal("a redirect was accepted as a token response")
	}
	if cl.TokenStatus(context.Background(), "acog_fat_secret") != StatusUnavailable {
		t.Fatal("status followed a redirect")
	}
	if hit.Load() {
		t.Fatal("a credential request followed a redirect to another host")
	}
}

func TestResponseSizeCap(t *testing.T) {
	cl := server(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"acog_fat_x","pad":"` + strings.Repeat("a", maxBody) + `"}`))
	})
	_, err := cl.ExchangeJWT(context.Background(), "a.b.c", "fdr_x", "org_x")
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized response: %v", err)
	}
}

func TestErrorsAndRetryAfter(t *testing.T) {
	for _, c := range []struct {
		status    int
		ra        string
		wantRA    time.Duration
		retryable bool
	}{
		{429, "7", 7 * time.Second, true},
		{503, "3600", time.Hour, true},
		{503, "3601", 0, true},
		{503, "-1", 0, true},
		{503, "soon", 0, true},
		{400, "", 0, false},
		{401, "", 0, false},
	} {
		cl := server(t, func(w http.ResponseWriter, r *http.Request) {
			if c.ra != "" {
				w.Header().Set("Retry-After", c.ra)
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad\u0007thing"}`))
		})
		_, err := cl.ExchangeJWT(context.Background(), "a.b.c", "fdr_x", "org_x")
		var e *Error
		if !errors.As(err, &e) || e.RetryAfter != c.wantRA || Retryable(err) != c.retryable {
			t.Errorf("%d %q: %+v retryable=%v", c.status, c.ra, e, Retryable(err))
		}
		if strings.ContainsRune(err.Error(), '\a') {
			t.Error("control character from the server reached the error text")
		}
	}
	// transport failures are retryable; local errors are not
	cl := New("http://127.0.0.1:1", "t")
	_, err := cl.ExchangeJWT(context.Background(), "a.b.c", "fdr_x", "org_x")
	if !Retryable(err) {
		t.Fatalf("connection refused not retryable: %v", err)
	}
	if Retryable(errors.New("not signed in")) {
		t.Fatal("a local error is retryable")
	}
}

func TestDPoPNonceRetriedOnceOnly(t *testing.T) {
	var calls atomic.Int32
	cl := server(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("DPoP-Nonce", "n"+itoa(int(calls.Load())))
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
	})
	k, _ := jose.GenerateKey()
	_, err := cl.Refresh(context.Background(), NewDPoP(k), "acog_grt_x")
	if !IsCode(err, "use_dpop_nonce") || calls.Load() != 2 {
		t.Fatalf("calls %d err %v", calls.Load(), err)
	}
}

func TestDPoPProofCarriesNonceAndHTU(t *testing.T) {
	var proofs []string
	cl := server(t, func(w http.ResponseWriter, r *http.Request) {
		proofs = append(proofs, r.Header.Get("DPoP"))
		if len(proofs) == 1 {
			w.Header().Set("DPoP-Nonce", "server-nonce")
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		_, _ = w.Write([]byte(tokenJSON("acog_fat_x", "Bearer", 300, "acog_grt_new")))
	})
	k, _ := jose.GenerateKey()
	d := NewDPoP(k)
	if _, err := cl.Refresh(context.Background(), d, "acog_grt_old"); err != nil {
		t.Fatal(err)
	}
	p, _ := jose.Parse(proofs[1])
	if p.Claims["nonce"] != "server-nonce" || p.Claims["htu"] != cl.Base+"/v1/oauth/token" || p.Claims["htm"] != "POST" ||
		p.Header["typ"] != "dpop+jwt" {
		t.Fatalf("proof %v %v", p.Header, p.Claims)
	}
	j, _ := p.HeaderJWK()
	if j.Thumbprint() != d.Thumbprint() || p.Verify(&k.PublicKey) != nil {
		t.Fatal("proof not signed by the device key")
	}
	p0, _ := jose.Parse(proofs[0])
	if p0.Claims["jti"] == p.Claims["jti"] {
		t.Fatal("jti reused across proofs")
	}
}

func TestRefreshKeepsRotatedTokenWhenAccessTokenInvalid(t *testing.T) {
	cl := server(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(tokenJSON("not-acog", "Bearer", 300, "acog_grt_rotated")))
	})
	k, _ := jose.GenerateKey()
	got, err := cl.Refresh(context.Background(), NewDPoP(k), "acog_grt_old")
	if err == nil || got == nil || got.RefreshToken != "acog_grt_rotated" {
		t.Fatalf("rotated refresh token lost: %+v %v", got, err)
	}
	cl = server(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(tokenJSON("acog_fat_x", "Bearer", 300, "")))
	})
	if _, err := cl.Refresh(context.Background(), NewDPoP(k), "acog_grt_old"); err == nil {
		t.Fatal("refresh without a rotated refresh token accepted")
	}
}

func TestTokenStatusShapes(t *testing.T) {
	for body, want := range map[string]string{
		`{"status":"active","expires_in":5}`: StatusActive,
		`{"status":"revoked"}`:               StatusRevoked,
		`{"status":"weird"}`:                 StatusUnavailable,
		`garbage`:                            StatusUnavailable,
	} {
		var sawKey string
		cl := server(t, func(w http.ResponseWriter, r *http.Request) {
			sawKey = r.Header.Get("X-Acog-Key")
			_, _ = w.Write([]byte(body))
		})
		if got := cl.TokenStatus(context.Background(), "acog_fat_t"); got != want || sawKey != "acog_fat_t" {
			t.Errorf("%s: %s (key %q)", body, got, sawKey)
		}
	}
}

func TestTokenStatusNeedsHTTP200(t *testing.T) {
	cl := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"status":"active"}`))
	})
	if got := cl.TokenStatus(context.Background(), "acog_fat_t"); got != StatusUnavailable {
		t.Fatalf("a 503 claiming active was read as %s", got)
	}
}

func TestDeviceVerificationURLMustBeHTTPS(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://acog.example/device":    true,
		"http://127.0.0.1:8080/device":   true,
		"http://localhost/device":        true,
		"http://acog.example/device":     false,
		"javascript:alert(1)":            false,
		"https://user:pw@acog.example/x": false,
		"file:///etc/passwd":             false,
		"":                               false,
	} {
		if got := httpsOrLoopback(u); got != ok {
			t.Errorf("httpsOrLoopback(%q) = %v, want %v", u, got, ok)
		}
	}
}
