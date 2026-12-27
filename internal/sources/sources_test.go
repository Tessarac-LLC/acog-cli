// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package sources

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"

func env(m map[string]string, c *http.Client) Env {
	if c == nil {
		c = http.DefaultClient
	}
	return Env{Getenv: func(k string) string { return m[k] }, HTTP: c,
		AWS: func(context.Context, string) (string, error) { return jwt, nil }}
}

func assertion(t *testing.T, spec string, e Env, aud string) (string, error) {
	t.Helper()
	kind, s, err := Parse(spec, e)
	if err != nil {
		return "", err
	}
	if kind != KindAssertion {
		t.Fatalf("%s: kind %v", spec, kind)
	}
	return s.Assertion(context.Background(), aud)
}

func TestGitHubActions(t *testing.T) {
	var gotAud, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAud, gotAuth = r.URL.Query().Get("audience"), r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"value":"` + jwt + `"}`))
	}))
	defer srv.Close()
	e := env(map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": srv.URL + "/token?api-version=2.0",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "rt"}, nil)
	got, err := assertion(t, "github-actions", e, "https://acog.example/gateway/o/org_1")
	if err != nil || got != jwt {
		t.Fatalf("%q %v", got, err)
	}
	if gotAud != "https://acog.example/gateway/o/org_1" || gotAuth != "Bearer rt" {
		t.Fatalf("aud %q auth %q", gotAud, gotAuth)
	}
	if _, err := assertion(t, "github-actions", env(nil, nil), "a"); err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Fatalf("missing permission not explained: %v", err)
	}
}

func TestGitHubActionsRefusesPlainHTTPToForeignHost(t *testing.T) {
	e := env(map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": "http://evil.example/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "rt"}, nil)
	if _, err := assertion(t, "github-actions", e, "a"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("plain http to a non-metadata host: %v", err)
	}
}

func TestGCPAndAzureMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Metadata-Flavor") == "Google" && r.URL.Query().Get("audience") == "aud1" && r.URL.Query().Get("format") == "full":
			_, _ = w.Write([]byte(jwt))
		case r.Header.Get("Metadata") == "true" && r.URL.Query().Get("resource") == "api://acog" && r.URL.Query().Get("client_id") == "cid":
			_, _ = w.Write([]byte(`{"access_token":"` + jwt + `"}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if got, err := assertion(t, "gcp", env(map[string]string{"GCE_METADATA_HOST": host}, nil), "aud1"); err != nil || got != jwt {
		t.Fatalf("gcp %q %v", got, err)
	}
	if got, err := assertion(t, "azure", env(map[string]string{"ACOG_AZURE_IMDS_HOST": host, "AZURE_CLIENT_ID": "cid"}, nil), "api://acog"); err != nil || got != jwt {
		t.Fatalf("azure %q %v", got, err)
	}
	if _, err := assertion(t, "gcp", env(map[string]string{"GCE_METADATA_HOST": host}, nil), ""); err == nil {
		t.Fatal("empty audience accepted")
	}
}

func TestFileEnvGitLabAWS(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "token")
	_ = os.WriteFile(p, []byte(jwt+"\n"), 0o600)
	if got, err := assertion(t, "k8s:"+p, env(nil, nil), ""); err != nil || got != jwt {
		t.Fatalf("k8s %q %v", got, err)
	}
	if got, err := assertion(t, "file:"+p, env(nil, nil), ""); err != nil || got != jwt {
		t.Fatalf("file %q %v", got, err)
	}
	if got, err := assertion(t, "gitlab:ACOG_JWT", env(map[string]string{"ACOG_JWT": jwt}, nil), ""); err != nil || got != jwt {
		t.Fatalf("gitlab %q %v", got, err)
	}
	if got, err := assertion(t, "env:X", env(map[string]string{"X": jwt}, nil), ""); err != nil || got != jwt {
		t.Fatalf("env %q %v", got, err)
	}
	if got, err := assertion(t, "aws", env(nil, nil), "aud"); err != nil || got != jwt {
		t.Fatalf("aws %q %v", got, err)
	}
	e := env(nil, nil)
	e.AWS = func(context.Context, string) (string, error) { return "", errors.New("no creds") }
	if _, err := assertion(t, "aws", e, "aud"); err == nil {
		t.Fatal("aws error swallowed")
	}
}

func TestRefusesBadValues(t *testing.T) {
	d := t.TempDir()
	big := filepath.Join(d, "big")
	_ = os.WriteFile(big, []byte(strings.Repeat("a", MaxAssertion+10)), 0o600)
	for _, c := range []struct{ spec, val string }{
		{"env:X", ""},
		{"env:X", "not-a-jwt"},
		{"env:X", "a.b.c d"},
		{"file:" + big, ""},
		{"file:" + filepath.Join(d, "missing"), ""},
	} {
		if _, err := assertion(t, c.spec, env(map[string]string{"X": c.val}, nil), "a"); err == nil {
			t.Fatalf("%s=%q accepted", c.spec, c.val)
		}
	}
	for _, spec := range []string{"", "nope", "env:", "env:1BAD", "gitlab:a-b", "file:"} {
		if _, _, err := Parse(spec, env(nil, nil)); err == nil {
			t.Fatalf("Parse(%q) accepted", spec)
		}
	}
	if k, _, _ := Parse("signin", env(nil, nil)); k != KindSignin {
		t.Fatal("signin kind")
	}
	if k, _, _ := Parse("registered", env(nil, nil)); k != KindRegistered {
		t.Fatal("registered kind")
	}
}

func TestAssertionSizeBoundary(t *testing.T) {
	mk := func(n int) string { return "a." + strings.Repeat("b", n-4) + ".c" }
	if _, err := CheckAssertion(mk(MaxAssertion)); err != nil {
		t.Fatalf("exactly %d bytes refused: %v", MaxAssertion, err)
	}
	if _, err := CheckAssertion(mk(MaxAssertion + 1)); err == nil {
		t.Fatal("one byte over the limit accepted")
	}
}

func TestMetadataRedirectsNotFollowed(t *testing.T) {
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_, _ = w.Write([]byte(`{"value":"` + jwt + `"}`))
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x", http.StatusFound)
	}))
	defer srv.Close()
	e := DefaultEnv()
	e.Getenv = func(k string) string {
		return map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": srv.URL + "/t", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "rt"}[k]
	}
	if _, err := assertion(t, "github-actions", e, "aud"); err == nil || hit {
		t.Fatalf("redirect followed (hit=%v err=%v)", hit, err)
	}
}
