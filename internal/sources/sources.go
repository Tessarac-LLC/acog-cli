// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package sources obtains a platform-signed assertion (an OIDC ID token) for
// `acog token --source …`: GitHub Actions, GitLab CI, Kubernetes
// projected tokens, GCP and Azure metadata servers, AWS STS
// GetWebIdentityToken, a file, or an environment variable.
//
// A source returns the assertion only. The exchange for an ACOG token, caching
// and locking live in package tokens.
package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// MaxAssertion is the gateway's assertion size limit.
const MaxAssertion = 16 << 10

// Source produces an assertion for a given audience.
type Source interface {
	Name() string
	Assertion(ctx context.Context, audience string) (string, error)
}

// Kind classifies a --source value.
type Kind int

const (
	KindAssertion  Kind = iota // platform or file/env assertion, exchanged for a token
	KindSignin                 // developer sign-in refresh
	KindRegistered             // registered host key
)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// Env lets tests replace the process environment and HTTP client.
type Env struct {
	Getenv func(string) string
	HTTP   *http.Client
	// AWS obtains a token from STS; replaced in tests.
	AWS func(ctx context.Context, audience string) (string, error)
}

// DefaultEnv uses the real environment.
func DefaultEnv() Env {
	return Env{
		Getenv: os.Getenv,
		HTTP: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		AWS: awsWebIdentityToken,
	}
}

// Parse turns a --source value into a kind and, for assertion sources, a Source.
func Parse(spec string, env Env) (Kind, Source, error) {
	name, arg, _ := strings.Cut(spec, ":")
	switch name {
	case "signin":
		return KindSignin, nil, nil
	case "registered":
		return KindRegistered, nil, nil
	case "github-actions":
		return KindAssertion, githubActions{env}, nil
	case "gitlab", "env":
		if arg == "" && name == "gitlab" {
			arg = "ACOG_ID_TOKEN" // conventional id_tokens name
		}
		if !envName.MatchString(arg) {
			return 0, nil, fmt.Errorf("--source %s:<VAR> needs an environment variable name", name)
		}
		return KindAssertion, envVar{name: name, v: arg, env: env}, nil
	case "k8s", "file":
		if arg == "" && name == "k8s" {
			arg = "/var/run/secrets/acog/token"
		}
		if arg == "" {
			return 0, nil, errors.New("--source file:<path> needs a path")
		}
		return KindAssertion, file{name: name, path: arg}, nil
	case "gcp":
		return KindAssertion, gcp{env}, nil
	case "azure":
		return KindAssertion, azure{env}, nil
	case "aws":
		return KindAssertion, aws{env}, nil
	case "":
		return 0, nil, errors.New("no token source: pass --source or set one in the profile (acog configure)")
	default:
		return 0, nil, fmt.Errorf("unknown source %q (github-actions, gitlab:<VAR>, k8s:<path>, gcp, azure, aws, file:<path>, env:<VAR>, signin, registered)", name)
	}
}

// CheckAssertion rejects values that cannot be a compact JWS before they are sent.
func CheckAssertion(a string) (string, error) {
	a = strings.TrimSpace(a)
	if a == "" {
		return "", errors.New("the token source returned an empty token")
	}
	if len(a) > MaxAssertion {
		return "", fmt.Errorf("the token source returned %d bytes; the gateway accepts at most %d", len(a), MaxAssertion)
	}
	if strings.Count(a, ".") != 2 || strings.ContainsAny(a, " \t\r\n") {
		return "", errors.New("the token source did not return a compact JWT")
	}
	return a, nil
}

type envVar struct {
	name, v string
	env     Env
}

func (e envVar) Name() string { return e.name + ":" + e.v }
func (e envVar) Assertion(context.Context, string) (string, error) {
	v := e.env.Getenv(e.v)
	if v == "" {
		return "", fmt.Errorf("environment variable %s is empty", e.v)
	}
	return CheckAssertion(v)
}

type file struct{ name, path string }

func (f file) Name() string { return f.name + ":" + f.path }
func (f file) Assertion(context.Context, string) (string, error) {
	fh, err := os.Open(f.path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, MaxAssertion+64))
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	return CheckAssertion(string(b))
}

// getJSON fetches a metadata URL. Only https, or plain http to a link-local or
// metadata host / loopback (the platforms' own metadata servers), is allowed.
func getJSON(ctx context.Context, c *http.Client, raw string, hdr map[string]string, out any) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && metadataHost(u.Hostname())) {
		return fmt.Errorf("refusing to fetch an identity token from %s over %s", u.Host, u.Scheme)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("identity token request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("identity token request answered %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if s, ok := out.(*string); ok {
		*s = string(body)
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("identity token response is not JSON")
	}
	return nil
}

func metadataHost(h string) bool {
	switch h {
	case "metadata.google.internal", "169.254.169.254", "fd00:ec2::254", "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// githubActions requests an OIDC token from the Actions runtime.
type githubActions struct{ env Env }

func (githubActions) Name() string { return "github-actions" }
func (g githubActions) Assertion(ctx context.Context, audience string) (string, error) {
	reqURL, reqTok := g.env.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), g.env.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqTok == "" {
		return "", errors.New("GitHub Actions OIDC is not available: the job needs `permissions: id-token: write`")
	}
	if audience == "" {
		return "", errors.New("no audience configured (set the profile's audience or ACOG_AUDIENCE)")
	}
	u, err := url.Parse(reqURL)
	if err != nil {
		return "", errors.New("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL")
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	var out struct {
		Value string `json:"value"`
	}
	if err := getJSON(ctx, g.env.HTTP, u.String(), map[string]string{"Authorization": "Bearer " + reqTok}, &out); err != nil {
		return "", err
	}
	return CheckAssertion(out.Value)
}

// gcp asks the metadata server for an ID token with the rule audience.
type gcp struct{ env Env }

func (gcp) Name() string { return "gcp" }
func (g gcp) Assertion(ctx context.Context, audience string) (string, error) {
	if audience == "" {
		return "", errors.New("no audience configured (set the profile's audience or ACOG_AUDIENCE)")
	}
	host := g.env.Getenv("GCE_METADATA_HOST")
	if host == "" {
		host = "metadata.google.internal"
	}
	u := "http://" + host + "/computeMetadata/v1/instance/service-accounts/default/identity?" +
		url.Values{"audience": {audience}, "format": {"full"}}.Encode()
	var body string
	if err := getJSON(ctx, g.env.HTTP, u, map[string]string{"Metadata-Flavor": "Google"}, &body); err != nil {
		return "", err
	}
	return CheckAssertion(body)
}

// azure asks the instance metadata service for a managed-identity token whose
// resource is the rule audience (the customer's app-registration URI).
type azure struct{ env Env }

func (azure) Name() string { return "azure" }
func (a azure) Assertion(ctx context.Context, audience string) (string, error) {
	if audience == "" {
		return "", errors.New("no audience configured: Azure rules use your app registration's application ID URI as the audience")
	}
	host := a.env.Getenv("ACOG_AZURE_IMDS_HOST")
	if host == "" {
		host = "169.254.169.254"
	}
	q := url.Values{"api-version": {"2018-02-01"}, "resource": {audience}}
	if id := a.env.Getenv("AZURE_CLIENT_ID"); id != "" {
		q.Set("client_id", id)
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := getJSON(ctx, a.env.HTTP, "http://"+host+"/metadata/identity/oauth2/token?"+q.Encode(),
		map[string]string{"Metadata": "true"}, &out); err != nil {
		return "", err
	}
	return CheckAssertion(out.AccessToken)
}

// aws uses STS GetWebIdentityToken (IAM outbound identity federation).
type aws struct{ env Env }

func (aws) Name() string { return "aws" }
func (a aws) Assertion(ctx context.Context, audience string) (string, error) {
	if audience == "" {
		return "", errors.New("no audience configured (set the profile's audience or ACOG_AUDIENCE)")
	}
	t, err := a.env.AWS(ctx, audience)
	if err != nil {
		return "", err
	}
	return CheckAssertion(t)
}
