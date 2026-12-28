// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

const localKey = "acogproxy_0123456789abcdefghijklmnopqrstuvwxyzABCD"

type src struct{ gw *fakegw.Server }

func (s src) Name() string { return "file:/t" }
func (s src) Assertion(context.Context, string) (string, error) {
	return s.gw.PlatformAssertion("sa", time.Hour), nil
}

type rig struct {
	gw   *fakegw.Server
	addr string // proxy host:port
	ln   net.Listener
	mu   sync.Mutex
	logs []string
}

func (r *rig) logged() string { r.mu.Lock(); defer r.mu.Unlock(); return strings.Join(r.logs, "\n") }

func newRig(t *testing.T) *rig {
	t.Helper()
	gw := fakegw.New()
	t.Cleanup(gw.Close)
	d := t.TempDir()
	cl := gwclient.New(gw.GatewayURL(), "t")
	m := &tokens.Manager{Profile: "p", Dirs: config.Dirs{Config: d, State: d}, Client: cl,
		Fetcher: &tokens.AssertionFetcher{Source: src{gw}, Audience: gw.Audience, RuleID: gw.RuleID, OrgID: gw.OrgID, Client: cl}}
	r := &rig{gw: gw}
	h, err := New(Options{Upstream: gw.GatewayURL() + "/gateway", LocalKey: localKey, Tokens: m,
		Log: func(s string) { r.mu.Lock(); r.logs = append(r.logs, s); r.mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := Server(h)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	r.addr, r.ln = ln.Addr().String(), ln
	return r
}

func (r *rig) upstream() []fakegw.UpstreamReq {
	return fakegw.Get(r.gw, func(s *fakegw.Server) []fakegw.UpstreamReq {
		return append([]fakegw.UpstreamReq(nil), s.Upstream...)
	})
}

func (r *rig) do(t *testing.T, method, path string, hdr map[string]string, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+r.addr+path, strings.NewReader(body))
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// raw sends bytes on a fresh connection and returns the status line.
func (r *rig) raw(t *testing.T, payload string) string {
	t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}

func TestForwardsWithInjectedTokenAndStrippedSlots(t *testing.T) {
	r := newRig(t)
	for name, hdr := range map[string]map[string]string{
		"authorization":  {"Authorization": "Bearer " + localKey},
		"x-api-key":      {"X-Api-Key": localKey, "Anthropic-Version": "2023-06-01"},
		"x-goog-api-key": {"X-Goog-Api-Key": localKey},
		"both-same":      {"Authorization": "Bearer " + localKey, "X-Api-Key": localKey},
	} {
		t.Run(name, func(t *testing.T) {
			hdr["Cookie"] = "session=abc"
			hdr["X-Forwarded-For"] = "1.2.3.4"
			resp := r.do(t, "POST", "/v1/messages?beta=true", hdr, `{"m":1}`)
			if resp.StatusCode != 200 {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("status %d %s", resp.StatusCode, b)
			}
			ups := r.upstream()
			u := ups[len(ups)-1]
			if u.Path != "/gateway/v1/messages" || u.RawQuery != "beta=true" {
				t.Fatalf("upstream path %q query %q", u.Path, u.RawQuery)
			}
			if !strings.HasPrefix(u.Token, "acog_fat_") {
				t.Fatal("token not injected")
			}
			for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Cookie", "X-Forwarded-For"} {
				if u.Header.Get(h) != "" {
					t.Fatalf("%s forwarded upstream", h)
				}
			}
			if strings.Contains(fmt.Sprint(u.Header), localKey) {
				t.Fatal("local key leaked upstream")
			}
			if string(u.Body) != `{"m":1}` {
				t.Fatalf("body %q", u.Body)
			}
		})
	}
}

func TestQueryKeySlotStripped(t *testing.T) {
	r := newRig(t)
	resp := r.do(t, "POST", "/v1beta/models/x:generateContent?key="+localKey+"&alt=sse", nil, "{}")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	u := r.upstream()[0]
	if strings.Contains(u.RawQuery, "key=") || u.RawQuery != "alt=sse" {
		t.Fatalf("key query param forwarded: %q", u.RawQuery)
	}
}

// Scenario 32: Origin header, foreign Host, missing local key, absolute-form,
// CONNECT — all refused, and nothing reaches the gateway.
func TestScenario32_Refusals(t *testing.T) {
	r := newRig(t)
	auth := map[string]string{"Authorization": "Bearer " + localKey}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range auth {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name string
		hdr  map[string]string
		path string
		want int
	}{
		{"origin", with(map[string]string{"Origin": "https://evil.example"}), "/v1/messages", 403},
		{"origin-null", with(map[string]string{"Origin": "null"}), "/v1/messages", 403},
		{"dns-rebinding-host", with(map[string]string{"Host": "evil.example:" + strings.Split(r.addr, ":")[1]}), "/v1/messages", 403},
		{"lan-host", with(map[string]string{"Host": "192.168.1.5"}), "/v1/messages", 403},
		{"missing-key", map[string]string{}, "/v1/messages", 401},
		{"wrong-key", map[string]string{"X-Api-Key": "sk-ant-not-the-key"}, "/v1/messages", 401},
		{"one-right-one-wrong", map[string]string{"Authorization": "Bearer " + localKey, "X-Api-Key": "other"}, "/v1/messages", 401},
		{"basic-auth", map[string]string{"Authorization": "Basic " + localKey}, "/v1/messages", 401},
		{"real-acog-key-is-not-the-local-key", map[string]string{"X-Acog-Key": "acog_live_abc"}, "/v1/messages", 401},
		{"dot-dot", auth, "/../v1/orgs", 400},
		{"encoded-dot-dot", auth, "/%2e%2e/v1/orgs", 400},
		{"encoded-slash", auth, "/v1%2f..%2forgs", 400},
		{"double-slash", auth, "//evil.example/x", 400},
		{"backslash", auth, "/v1\\..\\orgs", 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := r.do(t, "POST", c.path, c.hdr, "{}")
			if resp.StatusCode != c.want {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.want)
			}
		})
	}
	// Request-target forms only a raw connection can send.
	if got := r.raw(t, "GET http://evil.example/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "+localKey+"\r\n\r\n"); !strings.Contains(got, " 400 ") {
		t.Fatalf("absolute-form: %q", got)
	}
	if got := r.raw(t, "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\nAuthorization: Bearer "+localKey+"\r\n\r\n"); !strings.Contains(got, " 405 ") && !strings.Contains(got, " 400 ") {
		t.Fatalf("CONNECT: %q", got)
	}
	if got := r.raw(t, "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "+localKey+"\r\n\r\n"); !strings.Contains(got, " 400 ") {
		t.Fatalf("asterisk-form: %q", got)
	}
	if n := len(r.upstream()); n != 0 {
		t.Fatalf("%d refused requests reached the gateway", n)
	}
}

func TestLoopbackHostsAccepted(t *testing.T) {
	r := newRig(t)
	port := strings.Split(r.addr, ":")[1]
	for _, h := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port, "localhost", "LOCALHOST:" + port} {
		resp := r.do(t, "GET", "/v1/models", map[string]string{"Host": h, "X-Api-Key": localKey}, "")
		if resp.StatusCode != 200 {
			t.Fatalf("Host %q refused (%d)", h, resp.StatusCode)
		}
	}
}

// Request smuggling: a CL+TE request cannot carry a second request past the
// key check, and the gateway sees exactly one well-framed request.
func TestSmugglingDoesNotBypassChecks(t *testing.T) {
	r := newRig(t)
	smuggled := "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer " + localKey +
		"\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" +
		"GET /v1/smuggled HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, smuggled)
	all, _ := io.ReadAll(c)
	for _, u := range r.upstream() {
		if strings.Contains(u.Path, "smuggled") {
			t.Fatalf("smuggled request reached the gateway: %s", all)
		}
	}
	if n := len(r.upstream()); n > 1 {
		t.Fatalf("gateway saw %d requests", n)
	}
}

// Re-exchange and retry once on token_revoked, with the same body.
func TestRetryOnceOnRevoked(t *testing.T) {
	r := newRig(t)
	auth := map[string]string{"X-Api-Key": localKey}
	if resp := r.do(t, "POST", "/v1/messages", auth, `{"a":1}`); resp.StatusCode != 200 {
		t.Fatalf("warm-up %d", resp.StatusCode)
	}
	r.gw.RevokeAll()
	resp := r.do(t, "POST", "/v1/messages", auth, `{"a":2}`)
	if resp.StatusCode != 200 {
		t.Fatalf("after revocation %d", resp.StatusCode)
	}
	ups := r.upstream()
	if len(ups) != 3 {
		t.Fatalf("want warm-up + refused + retried, got %d upstream requests", len(ups))
	}
	if ups[1].Token == ups[2].Token || string(ups[2].Body) != `{"a":2}` {
		t.Fatal("retry did not use a new token and the same body")
	}
}

func TestRetryOnlyOnce(t *testing.T) {
	r := newRig(t)
	auth := map[string]string{"X-Api-Key": localKey}
	r.gw.Set(func(s *fakegw.Server) { s.AlwaysRevoked = true })
	resp := r.do(t, "POST", "/v1/messages", auth, `{}`)
	if resp.StatusCode != 401 {
		t.Fatalf("want the gateway's 401 passed through, got %d", resp.StatusCode)
	}
	if n := len(r.upstream()); n != 2 {
		t.Fatalf("want exactly one retry, got %d upstream requests", n)
	}
}

func TestLargeBodyStreamsWithoutRetry(t *testing.T) {
	old := MaxReplayBody
	MaxReplayBody = 16
	t.Cleanup(func() { MaxReplayBody = old })
	r := newRig(t)
	auth := map[string]string{"X-Api-Key": localKey}
	r.do(t, "POST", "/v1/messages", auth, "{}")
	r.gw.RevokeAll()
	body := strings.Repeat("x", 100)
	resp := r.do(t, "POST", "/v1/messages", auth, body)
	if resp.StatusCode != 401 {
		t.Fatalf("large body should not be replayed: %d", resp.StatusCode)
	}
	ups := r.upstream()
	if string(ups[len(ups)-1].Body) != body {
		t.Fatal("large body not streamed intact")
	}
	// the next small request recovers with a new token
	if resp := r.do(t, "POST", "/v1/messages", auth, "{}"); resp.StatusCode != 200 {
		t.Fatalf("recovery %d", resp.StatusCode)
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", "[::]:0", "192.168.1.1:0", "localhost:0", ":0", "example.com:80"} {
		if ln, err := Listen(a); err == nil {
			ln.Close()
			t.Fatalf("listened on %s", a)
		}
	}
}

func TestUnixSocketIs0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply to AF_UNIX on Windows")
	}
	dir, err := os.MkdirTemp("/tmp", "acogsock") // short path: sun_path is ~104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "p.sock")
	ln, err := Listen("unix:" + p)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}
	// in use: refused
	if _, err := Listen("unix:" + p); err == nil {
		t.Fatal("second listener replaced a live socket")
	}
	ln.Close()
	// a regular file at the path is never replaced
	f := filepath.Join(dir, "file")
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if _, err := Listen("unix:" + f); err == nil {
		t.Fatal("replaced a regular file")
	}
}

func TestNewRefusesShortKeyAndBadUpstream(t *testing.T) {
	if _, err := New(Options{Upstream: "https://gw.example", LocalKey: "short"}); err == nil {
		t.Fatal("short local key accepted")
	}
	if _, err := New(Options{Upstream: "http://gw.example", LocalKey: localKey}); err == nil {
		t.Fatal("plain-http non-loopback upstream accepted")
	}
}

// Red-team finding 5 (proxy survivors) and findings 13, 17, 18.
func TestProxyGuardsPrecisely(t *testing.T) {
	r := newRig(t)
	key := "Authorization: Bearer " + localKey + "\r\n"
	for name, c := range map[string]struct{ req, want string }{
		"connect-authority-form": {"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n" + key + "\r\n", " 405 "},
		"connect-origin-form":    {"CONNECT /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 405 "},
		"raw-backslash":          {"GET /v1\\..\\orgs HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
		"encoded-nul":            {"GET /v1/a%00b HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
		"double-encoding":        {"GET /v1/%252e%252e/orgs HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
		"semicolon-segment":      {"GET /v1/..;/orgs HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
		"encoded-semicolon":      {"GET /v1/x%3bjsessionid HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
		"semicolon-query":        {"GET /v1/models?a=1;b=2 HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
		"bad-escape-query":       {"GET /v1/models?c=%zz HTTP/1.1\r\nHost: 127.0.0.1\r\n" + key + "\r\n", " 400 "},
	} {
		if got := r.raw(t, c.req); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want%s", name, got, c.want)
		}
	}
	if n := len(r.upstream()); n != 0 {
		t.Fatalf("%d refused requests reached the gateway", n)
	}
	logs := r.logged()
	if !strings.Contains(logs, "refused 405 CONNECT") || !strings.Contains(logs, "refused 400 GET /v1/a") {
		t.Fatalf("refusals not logged:\n%s", logs)
	}
	if strings.Contains(logs, localKey) {
		t.Fatal("the local key was logged")
	}
}

func TestProxyStripsHopAndIdentityHeadersAndRewritesHost(t *testing.T) {
	r := newRig(t)
	resp := r.do(t, "POST", "/v1/messages", map[string]string{"X-Api-Key": localKey,
		"Proxy-Authorization": "Basic Zm9vOmJhcg==", "Forwarded": "for=1.2.3.4", "X-Real-Ip": "1.2.3.4",
		"X-Forwarded-Host": "evil", "X-Forwarded-Proto": "http", "Api-Key": localKey}, "{}")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	u := r.upstream()[0]
	for _, h := range []string{"Proxy-Authorization", "Forwarded", "X-Real-Ip", "X-Forwarded-Host", "X-Forwarded-Proto", "Api-Key"} {
		if u.Header.Get(h) != "" {
			t.Errorf("%s forwarded upstream", h)
		}
	}
	if want := strings.TrimPrefix(r.gw.GatewayURL(), "http://"); u.Host != want {
		t.Fatalf("upstream Host %q, want the gateway's %q", u.Host, want)
	}
}

func TestProxyKeepsQueryExceptKey(t *testing.T) {
	r := newRig(t)
	resp := r.do(t, "GET", "/v1/models?b=2&a=1&key="+localKey+"&c=%20x&key=", map[string]string{}, "")
	if resp.StatusCode != 401 { // a key= that is empty or different refuses the request
		t.Fatalf("an empty key= slot must fail the key check, got %d", resp.StatusCode)
	}
	resp = r.do(t, "GET", "/v1/models?b=2&a=1&key="+localKey+"&c=%20x", map[string]string{}, "")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := r.upstream()[0].RawQuery; got != "b=2&a=1&c=%20x" {
		t.Fatalf("upstream query %q", got)
	}
}

// A 401 that is not token_revoked/token_expired is the gateway's answer and is
// not retried.
func TestNoRetryOnOtherUnauthorized(t *testing.T) {
	r := newRig(t)
	r.do(t, "POST", "/v1/messages", map[string]string{"X-Api-Key": localKey}, "{}")
	r.gw.Set(func(s *fakegw.Server) { s.UpstreamStatus = 401 })
	resp := r.do(t, "POST", "/v1/messages", map[string]string{"X-Api-Key": localKey}, "{}")
	if resp.StatusCode != 401 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if n := len(r.upstream()); n != 2 {
		t.Fatalf("a plain 401 was retried: %d upstream requests", n)
	}
}
