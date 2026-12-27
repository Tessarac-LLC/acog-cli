// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package proxy is `acog proxy`: a loopback injector for clients that can only
// send a static API key (Cursor, Cline, Continue, Aider, Gemini CLI, Copilot
// BYOK) and for pod sidecars.
//
// It is a local attack surface, so every request must pass, in order:
//
//  1. no CONNECT and no absolute-form or authority-form request target: the
//     upstream is fixed, the proxy is never a general forward proxy;
//  2. no Origin header: browsers attach one to cross-origin and to all
//     non-GET requests, so a web page cannot drive the proxy;
//  3. a loopback Host (127.0.0.1, localhost, [::1]): a DNS-rebinding page
//     reaches the proxy under its own host name and is refused;
//  4. the stable local key in a credential slot: another local user, or any
//     process that has not been given the key, is refused (on a 0600 Unix
//     socket the file mode refuses other users first);
//  5. a request path with no dot-segments, encoded separators or backslashes,
//     so it cannot climb out of the gateway path on the upstream.
//
// Then every inbound credential slot is stripped, the ACOG token is injected
// as x-acog-key, and the request goes to the one configured gateway. If the
// gateway answers 401 with x-acog-auth-error token_revoked or token_expired,
// the proxy gets a new token and retries once (bodies up to MaxReplayBody).
package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
)

// Tokens supplies ACOG access tokens.
type Tokens interface {
	Get(ctx context.Context) (string, error)
	Replace(ctx context.Context, bad string) (string, error)
}

// MaxReplayBody is the largest request body kept in memory so it can be
// replayed after a token_revoked answer. Larger bodies stream without a retry.
var MaxReplayBody = 32 << 20

// credentialHeaders are every inbound slot a client may put a key in. They are
// all checked against the local key and all stripped before forwarding.
var credentialHeaders = []string{"Authorization", "X-Api-Key", "Api-Key", "X-Acog-Key", "X-Goog-Api-Key"}

// strippedHeaders are removed from every forwarded request in addition.
var strippedHeaders = []string{"Proxy-Authorization", "Cookie", "Forwarded", "X-Forwarded-For",
	"X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"}

// Options configure a proxy.
type Options struct {
	Upstream string // normalized gateway URL
	LocalKey string
	Tokens   Tokens
	// Transport is the upstream transport (tests); nil means a default with
	// TLS verification on.
	Transport http.RoundTripper
	Log       func(string)
}

type handler struct {
	o        Options
	upstream *url.URL
	rp       *httputil.ReverseProxy
}

type ctxKey struct{}

// replay carries the buffered body for one retry.
type replay struct {
	body     []byte
	complete bool // the whole body is in body
}

// New builds the proxy handler.
func New(o Options) (http.Handler, error) {
	if len(o.LocalKey) < 32 {
		return nil, errors.New("proxy: a local key of at least 32 characters is required")
	}
	gw, err := config.NormalizeGatewayURL(o.Upstream)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(gw)
	tr := o.Transport
	if tr == nil {
		tr = &http.Transport{
			// An HTTPS_PROXY (corporate egress) only sees a CONNECT tunnel; the
			// token travels inside TLS to the gateway.
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Minute, // long generations
		}
	}
	h := &handler{o: o, upstream: u}
	h.rp = &httputil.ReverseProxy{
		Rewrite:       h.rewrite,
		Transport:     &injector{h: h, next: tr},
		FlushInterval: -1, // stream server-sent events as they arrive
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			h.log("upstream error: " + err.Error())
			http.Error(w, "acog proxy: gateway unreachable or token unavailable", http.StatusBadGateway)
		},
	}
	return h, nil
}

func (h *handler) log(s string) {
	if h.o.Log != nil {
		h.o.Log(s)
	}
}

// refuse answers a refused request and logs one line (status, method, path and
// reason; never headers, the query, or the body).
func (h *handler) refuse(w http.ResponseWriter, r *http.Request, status int, msg string) {
	h.log(fmt.Sprintf("refused %d %s %s: %s", status, printable(r.Method), printable(r.URL.Path), msg))
	refuse(w, status, msg)
}

func printable(s string) string {
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func refuse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "acog proxy: "+msg+"\n")
}

func loopbackHost(hostport string) bool {
	if hostport == "" {
		return false
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return config.IsLoopbackHost(host)
}

// safePath refuses paths that could address something outside the gateway
// prefix once an upstream server decodes and normalizes them.
func safePath(r *http.Request) bool {
	// A raw backslash never appears in raw: EscapedPath encodes it as %5C.
	raw := r.URL.EscapedPath()
	if !strings.HasPrefix(raw, "/") || strings.Contains(raw, "//") || strings.ContainsRune(raw, ';') {
		return false
	}
	low := strings.ToLower(raw)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%00", "%25", "%3b"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func (h *handler) localKeyOK(r *http.Request) bool {
	var seen []string
	for _, name := range credentialHeaders {
		for _, v := range r.Header.Values(name) {
			if name == "Authorization" {
				scheme, cred, ok := strings.Cut(v, " ")
				if !ok || !strings.EqualFold(scheme, "Bearer") {
					return false
				}
				v = strings.TrimSpace(cred)
			}
			seen = append(seen, v)
		}
	}
	for _, v := range r.URL.Query()["key"] { // Gemini-style ?key=
		seen = append(seen, v)
	}
	if len(seen) == 0 {
		return false
	}
	for _, v := range seen {
		if subtle.ConstantTimeCompare([]byte(v), []byte(h.o.LocalKey)) != 1 {
			return false
		}
	}
	return true
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		h.refuse(w, r, http.StatusMethodNotAllowed, "CONNECT is not supported; the upstream is fixed")
		return
	case !strings.HasPrefix(r.RequestURI, "/"):
		h.refuse(w, r, http.StatusBadRequest, "absolute-form request targets are not supported; the upstream is fixed")
		return
	case len(r.Header.Values("Origin")) > 0:
		h.refuse(w, r, http.StatusForbidden, "requests from web pages (Origin header) are refused")
		return
	case !loopbackHost(r.Host):
		h.refuse(w, r, http.StatusForbidden, "Host must be 127.0.0.1, localhost or [::1]")
		return
	case !validQuery(r.URL.RawQuery):
		h.refuse(w, r, http.StatusBadRequest, "malformed query string")
		return
	case !h.localKeyOK(r):
		h.refuse(w, r, http.StatusUnauthorized, "missing or wrong local key (see `acog proxy --show-key`)")
		return
	case !safePath(r):
		h.refuse(w, r, http.StatusBadRequest, "request path is not allowed")
		return
	}

	rp := &replay{}
	if r.Body != nil && r.Body != http.NoBody {
		buf, err := io.ReadAll(io.LimitReader(r.Body, int64(MaxReplayBody)+1))
		if err != nil {
			h.refuse(w, r, http.StatusBadRequest, "could not read the request body")
			return
		}
		if len(buf) <= MaxReplayBody {
			rp.body, rp.complete = buf, true
			r.Body = io.NopCloser(bytes.NewReader(buf))
			r.ContentLength = int64(len(buf))
		} else {
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
		}
	} else {
		rp.complete = true
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, rp))
	h.rp.ServeHTTP(w, r)
}

func (h *handler) rewrite(pr *httputil.ProxyRequest) {
	out := pr.Out
	out.URL.Scheme = h.upstream.Scheme
	out.URL.Host = h.upstream.Host
	out.URL.Path = h.upstream.Path + pr.In.URL.Path
	out.URL.RawPath = ""
	out.URL.RawQuery = withoutKeyParam(pr.In.URL.RawQuery)
	out.Host = h.upstream.Host
	for _, name := range credentialHeaders {
		out.Header.Del(name)
	}
	for _, name := range strippedHeaders {
		out.Header.Del(name)
	}
}

// injector adds the token and retries once on a revoked/expired answer.
type injector struct {
	h    *handler
	next http.RoundTripper
}

func (t *injector) RoundTrip(req *http.Request) (*http.Response, error) {
	tok, err := t.h.o.Tokens.Get(req.Context())
	if err != nil {
		return nil, fmt.Errorf("get ACOG token: %w", err)
	}
	rp, _ := req.Context().Value(ctxKey{}).(*replay)
	first := req.Clone(req.Context())
	if rp != nil && rp.complete {
		first.Body = io.NopCloser(bytes.NewReader(rp.body))
	}
	first.Header.Set("X-Acog-Key", tok)
	resp, err := t.next.RoundTrip(first)
	if err != nil {
		return nil, err
	}
	reason := resp.Header.Get("X-Acog-Auth-Error")
	if resp.StatusCode != http.StatusUnauthorized || (reason != "token_revoked" && reason != "token_expired") ||
		rp == nil || !rp.complete {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	t.h.log("gateway answered " + reason + "; getting a new token and retrying once")
	tok2, err := t.h.o.Tokens.Replace(req.Context(), tok)
	if err != nil {
		return nil, fmt.Errorf("get a new ACOG token: %w", err)
	}
	second := req.Clone(req.Context())
	second.Body = io.NopCloser(bytes.NewReader(rp.body))
	second.Header.Set("X-Acog-Key", tok2)
	return t.next.RoundTrip(second)
}

// Server wraps the handler with conservative limits.
func Server(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// "OPTIONS *" goes to the handler (and is refused) instead of Go's
		// built-in 200.
		DisableGeneralOptionsHandler: true,
		IdleTimeout:                  2 * time.Minute,
		MaxHeaderBytes:               64 << 10,
	}
}

// validQuery accepts only queries Go parses without loss (no ';' separators,
// no bad escapes), so what is checked is exactly what is forwarded.
func validQuery(raw string) bool {
	_, err := url.ParseQuery(raw)
	return err == nil
}

// withoutKeyParam drops every key= parameter (a Gemini-style credential slot)
// and keeps everything else byte for byte, in order.
func withoutKeyParam(raw string) string {
	if raw == "" {
		return ""
	}
	var kept []string
	for _, part := range strings.Split(raw, "&") {
		name, _, _ := strings.Cut(part, "=")
		if n, err := url.QueryUnescape(name); err == nil && n == "key" {
			continue
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, "&")
}
