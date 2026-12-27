// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package fakegw is an in-process stand-in for the ACOG gateway used by the
// helper's tests: gateway-auth's token, authorize, revoke, enrol and rollover
// endpoints (token exchange, sign-in and registered-key routes) and the data
// plane's token status and model routes.
//
// It verifies what the real server must verify (DPoP proofs and nonces, PKCE,
// refresh rotation with the lost-response rule, strict replay for registered
// keys, clone detection) so that the helper's tests fail if the helper sends
// something a correct server would refuse.
package fakegw

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/jose"
)

// Server is the fake gateway.
type Server struct {
	*httptest.Server

	mu  sync.Mutex
	Now func() time.Time

	OrgID    string
	RuleID   string // oidc rule
	Audience string
	// Issuer key that signs "platform" assertions the oidc rule trusts.
	IssuerKey *ecdsa.PrivateKey
	Issuer    string

	Lifetime time.Duration

	// RequireNonce makes the token endpoint demand a DPoP nonce.
	RequireNonce bool
	nonce        string

	// DropNextTokenResponse mints a token but closes the connection instead of
	// answering (lost response).
	DropNextTokenResponse bool
	// FailExchanges makes the token endpoint answer with this status (0 = off).
	FailExchanges int
	// ExchangeDelay is slept inside the token endpoint (concurrency tests).
	ExchangeDelay time.Duration

	tokens   map[string]*token // access token -> record
	codes    map[string]*code
	grants   map[string]*grant
	refresh  map[string]*refreshRec // refresh token -> record
	jtis     map[string]bool        // DPoP jti replay
	replay   map[string]bool        // strict replay (sha256 of assertion)
	lineages map[string]*lineage
	enrCodes map[string]*enrCode

	Exchanges      int // successful mints of any kind
	TokenRequests  int // every request to the token endpoint
	SigninRefreshs int
	StatusCalls    int
	// Upstream records every data-plane request (headers cloned).
	Upstream []UpstreamReq
	// UpstreamStatus overrides the data-plane answer once (0 = normal).
	UpstreamStatus int
	// CodeSuffix is appended to issued authorization codes (opaque-code tests).
	CodeSuffix string
	// LostResponseWindow is how long a rotated refresh token may be
	// re-presented (60 s). Tests set it to -1 to make any reuse fatal.
	LostResponseWindow time.Duration
	// RefuseRolloverResend refuses an idempotent re-send of an applied
	// rollover (stricter than the protocol requires).
	RefuseRolloverResend bool
	// RefuseRollovers refuses every rollover.
	RefuseRollovers bool
	// EnrollKid and EnrollInterval override the enrol answer when set.
	EnrollKid      string
	EnrollInterval int
	// AlwaysRevoked makes the data plane refuse every token as revoked.
	AlwaysRevoked bool

	dropRollover bool

	// LastRevoked is the last refresh token presented to the revoke endpoint.
	LastRevoked string
	// EnrollLineage, EnrollRule and EnrollAudience override the enrol answer.
	EnrollLineage, EnrollRule, EnrollAudience string
	// KeyStorage records key_storage from the last redemption and enrolment.
	RedeemKeyStorage, EnrollKeyStorage string
}

// UpstreamReq is one request the fake data plane received.
type UpstreamReq struct {
	Method, Path, RawQuery, Host string
	Header                       http.Header
	Body                         []byte
	Token                        string
}

type token struct {
	expires time.Time
	revoked bool
	grant   string
}

type code struct {
	challenge, redirect, jkt, resource string
	expires                            time.Time
	used                               bool
}

type grant struct {
	id      string
	jkt     string
	current string // current refresh token
	revoked bool
}

type refreshRec struct {
	grant     string
	rotatedAt time.Time // zero while current
	successor string
	jkt       string
}

type lineage struct {
	id       string
	current  jose.JWK
	previous map[string]time.Time // superseded kid -> grace end
	children map[string]string    // parent kid -> child kid
	keys     map[string]jose.JWK  // every key the lineage ever had, by kid
	quarant  bool
}

type enrCode struct {
	ruleID string
	used   bool
}

// New starts a fake gateway on loopback http.
func New() *Server {
	ik, _ := jose.GenerateKey()
	s := &Server{
		Now: time.Now, OrgID: "org_test", RuleID: "fdr_oidc", IssuerKey: ik,
		Issuer: "https://issuer.example", Lifetime: 300 * time.Second,
		tokens: map[string]*token{}, codes: map[string]*code{}, grants: map[string]*grant{},
		refresh: map[string]*refreshRec{}, jtis: map[string]bool{}, replay: map[string]bool{},
		lineages: map[string]*lineage{}, enrCodes: map[string]*enrCode{},
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.route))
	s.Audience = "https://acog.example/gateway/o/" + s.OrgID
	return s
}

// URL is the gateway base URL.
func (s *Server) GatewayURL() string { return s.Server.URL }

// PlatformAssertion signs an assertion as the trusted issuer would.
func (s *Server) PlatformAssertion(sub string, ttl time.Duration) string {
	now := s.Now()
	j, _ := jose.Sign(s.IssuerKey, map[string]any{"kid": "k1", "typ": "JWT"}, map[string]any{
		"iss": s.Issuer, "sub": sub, "aud": s.Audience, "iat": now.Unix(), "exp": now.Add(ttl).Unix(),
	})
	return j
}

// NewEnrollmentCode returns a one-time code for the registered-key rule, in
// the enrolment code layout: code_id[0:26] rule_id[26:52] expiry[52:60] random[60:76].
// ruleID must be a 26-byte id.
func (s *Server) NewEnrollmentCode(ruleID string) string {
	if len(ruleID) != 26 {
		panic("fakegw: rule ids are 26 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	payload := make([]byte, 0, 76)
	payload = append(payload, []byte(("cod_" + jose.RandomID(30))[:26])...)
	payload = append(payload, ruleID...)
	exp := uint64(s.Now().Add(10 * time.Minute).Unix())
	for i := 7; i >= 0; i-- {
		payload = append(payload, byte(exp>>(8*uint(i))))
	}
	rnd, _ := jose.B64().DecodeString(jose.RandomID(16))
	payload = append(payload, rnd...)
	c := "acog_enr_" + jose.B64().EncodeToString(payload) + ".mac" + jose.RandomID(8)
	s.enrCodes[c] = &enrCode{ruleID: ruleID}
	return c
}

func (s *Server) mint(grantID string) (string, time.Duration) {
	t := "acog_fat_" + strings.NewReplacer("-", "a", "_", "b").Replace(jose.RandomID(32))
	s.tokens[t] = &token{expires: s.Now().Add(s.Lifetime), grant: grantID}
	s.Exchanges++
	return t, s.Lifetime
}

// Revoke marks an access token revoked (deny marker).
func (s *Server) Revoke(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tokens[tok]; ok {
		t.revoked = true
	}
}

// RevokeAll revokes every live access token (rule narrowed).
func (s *Server) RevokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		t.revoked = true
	}
}

// Flush drops every projection (Dragonfly flush).
func (s *Server) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]*token{}
}

// TokenCount returns how many access tokens were minted.
func (s *Server) TokenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Exchanges
}

// Lineage returns lineage state for assertions in tests.
func (s *Server) LineageQuarantined(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lineages[id]
	return l != nil && l.quarant
}

// LineageCurrentKid returns the lineage's current key id.
func (s *Server) LineageCurrentKid(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.lineages[id]; l != nil {
		return l.current.Thumbprint()
	}
	return ""
}

// GrantRevoked reports whether a sign-in grant was deleted.
func (s *Server) GrantRevoked(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.grants[id]
	return g == nil || g.revoked
}

// GrantIDs lists sign-in grants.
func (s *Server) GrantIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id := range s.grants {
		out = append(out, id)
	}
	return out
}

func oauthErr(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/oauth/token", "/anthropic/v1/oauth/token":
		s.handleToken(w, r)
	case "/v1/federation/authorize":
		s.handleAuthorize(w, r)
	case "/v1/federation/revoke":
		s.handleRevoke(w, r)
	case "/v1/federation/enroll":
		s.handleEnroll(w, r)
	case "/v1/federation/rollover":
		s.handleRollover(w, r)
	case "/v1/token/status":
		s.handleStatus(w, r)
	default:
		s.handleDataPlane(w, r)
	}
}

// ---- data plane ----

func (s *Server) check(tok string) (int, string) {
	t, ok := s.tokens[tok]
	switch {
	case !ok || t.revoked:
		return 401, "token_revoked"
	case !s.Now().Before(t.expires):
		return 401, "token_expired"
	}
	return 200, ""
}

func (s *Server) handleDataPlane(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	tok := r.Header.Get("x-acog-key")
	s.mu.Lock()
	s.Upstream = append(s.Upstream, UpstreamReq{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Host: r.Host,
		Header: r.Header.Clone(), Body: body, Token: tok})
	status, reason := s.check(tok)
	if s.AlwaysRevoked {
		status, reason = 401, "token_revoked"
	}
	override := s.UpstreamStatus
	s.UpstreamStatus = 0
	s.mu.Unlock()
	if status != 200 {
		w.Header().Set("x-acog-auth-error", reason)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":{"type":"authentication_error","message":"missing or invalid API key"}}`)
		return
	}
	if override != 0 {
		w.WriteHeader(override)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": r.URL.Path, "len": len(body)})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("x-acog-key")
	s.mu.Lock()
	s.StatusCalls++
	status, _ := s.check(tok)
	var exp time.Duration
	if t, ok := s.tokens[tok]; ok {
		exp = t.expires.Sub(s.Now())
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if status == 200 {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "active", "expires_in": int(exp.Seconds())})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "revoked"})
}

// ---- gateway-auth ----

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthErr(w, 405, "invalid_request", "POST only")
		return
	}
	s.mu.Lock()
	s.TokenRequests++
	fail, delay := s.FailExchanges, s.ExchangeDelay
	s.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if fail != 0 {
		w.Header().Set("Retry-After", "1")
		oauthErr(w, fail, "temporarily_unavailable", "injected")
		return
	}
	var grantType string
	var form url.Values
	var js map[string]string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&js); err != nil {
			oauthErr(w, 400, "invalid_request", "bad json")
			return
		}
		grantType = js["grant_type"]
	} else {
		if err := r.ParseForm(); err != nil {
			oauthErr(w, 400, "invalid_request", "bad form")
			return
		}
		form = r.PostForm
		grantType = form.Get("grant_type")
	}
	switch grantType {
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		s.exchange(w, r, js)
	case "authorization_code":
		s.redeem(w, r, form)
	case "refresh_token":
		s.refreshGrant(w, r, form)
	default:
		oauthErr(w, 400, "unsupported_grant_type", "")
	}
}

func (s *Server) writeToken(w http.ResponseWriter, tok string, life time.Duration, refresh string) {
	if s.DropNextTokenResponse {
		s.DropNextTokenResponse = false
		hj, ok := w.(http.Hijacker)
		if ok {
			c, _, _ := hj.Hijack()
			_ = c.Close()
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	resp := map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": int(life.Seconds()), "scope": "proxy"}
	if refresh != "" {
		resp["refresh_token"] = refresh
		resp["scope"] = "gateway:proxy"
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func claimInt(c map[string]any, k string) (int64, bool) {
	f, ok := c[k].(float64)
	return int64(f), ok
}

func (s *Server) exchange(w http.ResponseWriter, r *http.Request, js map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if js["organization_id"] != s.OrgID {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	p, err := jose.Parse(js["assertion"])
	if err != nil {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	now := s.Now()
	exp, ok1 := claimInt(p.Claims, "exp")
	iat, ok2 := claimInt(p.Claims, "iat")
	if !ok1 || !ok2 || now.Unix() >= exp+30 || iat > now.Unix()+30 {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	ruleID := js["federation_rule_id"]
	if ruleID == s.RuleID {
		if p.Verify(&s.IssuerKey.PublicKey) != nil || p.Claims["iss"] != s.Issuer || p.Claims["aud"] != s.Audience {
			oauthErr(w, 400, "invalid_grant", "")
			return
		}
		tok, life := s.mint("")
		s.writeToken(w, tok, life, "")
		return
	}
	// registered key rule
	if p.Header["typ"] != "acog-exchange+jwt" || p.Claims["iss"] != "acog:fdr:"+ruleID || p.Claims["aud"] != s.Audience {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	sub, _ := p.Claims["sub"].(string)
	l := s.lineages[sub]
	if l == nil || l.quarant || exp-iat > 300 {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	kid, _ := p.Header["kid"].(string)
	var pubJWK jose.JWK
	switch {
	case kid == l.current.Thumbprint():
		pubJWK = l.current
	default:
		if end, ok := l.previous[kid]; ok && now.Before(end) {
			pubJWK = l.keys[kid] // grace period: still accepted
		} else if ok {
			// superseded key used after grace: clone detected
			l.quarant = true
			oauthErr(w, 400, "invalid_grant", "")
			return
		} else {
			oauthErr(w, 400, "invalid_grant", "")
			return
		}
	}
	pub, err := pubJWK.PublicKey()
	if err != nil || p.Verify(pub) != nil {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	h := sha256.Sum256([]byte(js["assertion"]))
	hk := string(h[:])
	if s.replay[hk] {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	s.replay[hk] = true
	tok, life := s.mint("")
	s.writeToken(w, tok, life, "")
}

// verifyDPoP checks a DPoP proof and returns its key thumbprint. Caller holds mu.
func (s *Server) verifyDPoP(w http.ResponseWriter, r *http.Request, htu string) (string, bool) {
	proof := r.Header.Get("DPoP")
	p, err := jose.Parse(proof)
	if err != nil || p.Header["typ"] != "dpop+jwt" {
		oauthErr(w, 400, "invalid_dpop_proof", "")
		return "", false
	}
	j, err := p.HeaderJWK()
	if err != nil {
		oauthErr(w, 400, "invalid_dpop_proof", "")
		return "", false
	}
	pub, err := j.PublicKey()
	if err != nil || p.Verify(pub) != nil {
		oauthErr(w, 400, "invalid_dpop_proof", "")
		return "", false
	}
	iat, _ := claimInt(p.Claims, "iat")
	if d := s.Now().Unix() - iat; d > 60 || d < -60 {
		oauthErr(w, 400, "invalid_dpop_proof", "iat")
		return "", false
	}
	if p.Claims["htm"] != r.Method || p.Claims["htu"] != htu {
		oauthErr(w, 400, "invalid_dpop_proof", "htu/htm")
		return "", false
	}
	jti, _ := p.Claims["jti"].(string)
	if jti == "" || s.jtis[jti] {
		oauthErr(w, 400, "invalid_dpop_proof", "jti")
		return "", false
	}
	if s.RequireNonce {
		if s.nonce == "" || p.Claims["nonce"] != s.nonce {
			s.nonce = jose.RandomID(12)
			w.Header().Set("DPoP-Nonce", s.nonce)
			oauthErr(w, 400, "use_dpop_nonce", "")
			return "", false
		}
	}
	s.jtis[jti] = true
	return j.Thumbprint(), true
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect := q.Get("redirect_uri")
	ru, err := url.Parse(redirect)
	if err != nil || ru.Scheme != "http" || ru.Hostname() != "127.0.0.1" || ru.Path != "/callback" {
		http.Error(w, "bad redirect_uri", 400)
		return
	}
	if q.Get("client_id") != "acog-cli" || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("scope") != "gateway:proxy" || q.Get("dpop_jkt") == "" || q.Get("state") == "" {
		http.Error(w, "bad authorize request", 400)
		return
	}
	// The real gateway's codes are self-authenticating: acog_gac_<base62>_<base64url MAC>
	// (the MAC holds "_" and "-"); CodeSuffix lets a test add characters that
	// need URL escaping. The helper must treat the code as opaque.
	c := "acog_gac_" + strings.NewReplacer("-", "a", "_", "b").Replace(jose.RandomID(16)) + "_" + jose.RandomID(32) + "-_" + s.CodeSuffix
	s.mu.Lock()
	s.codes[c] = &code{challenge: q.Get("code_challenge"), redirect: redirect, jkt: q.Get("dpop_jkt"),
		resource: q.Get("resource"), expires: s.Now().Add(60 * time.Second)}
	s.mu.Unlock()
	v := url.Values{"code": {c}, "state": {q.Get("state")}}
	// Test fake: redirect_uri was checked above to be http://127.0.0.1:<port>/callback.
	http.Redirect(w, r, redirect+"?"+v.Encode(), http.StatusFound) // nosemgrep: go.lang.security.injection.open-redirect.open-redirect
}

func (s *Server) redeem(w http.ResponseWriter, r *http.Request, f url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jkt, ok := s.verifyDPoP(w, r, s.URL+"/v1/oauth/token")
	if !ok {
		return
	}
	c := s.codes[f.Get("code")]
	if c == nil || c.used || !s.Now().Before(c.expires) || f.Get("client_id") != "acog-cli" ||
		f.Get("redirect_uri") != c.redirect || c.jkt != jkt || f.Get("resource") != c.resource {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	if subtle.ConstantTimeCompare([]byte(jose.B64().EncodeToString(sum[:])), []byte(c.challenge)) != 1 {
		oauthErr(w, 400, "invalid_grant", "pkce")
		return
	}
	c.used = true
	s.RedeemKeyStorage = f.Get("key_storage")
	g := &grant{id: "ogr_" + jose.RandomID(6), jkt: jkt}
	s.grants[g.id] = g
	rt := s.newRefresh(g)
	tok, life := s.mint(g.id)
	s.writeToken(w, tok, life, rt)
}

func (s *Server) newRefresh(g *grant) string {
	rt := "acog_grt_" + g.id + "_" + jose.RandomID(24) + "_mac"
	s.refresh[rt] = &refreshRec{grant: g.id, jkt: g.jkt}
	g.current = rt
	return rt
}

func (s *Server) refreshGrant(w http.ResponseWriter, r *http.Request, f url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jkt, ok := s.verifyDPoP(w, r, s.URL+"/v1/oauth/token")
	if !ok {
		return
	}
	rr := s.refresh[f.Get("refresh_token")]
	if rr == nil || f.Get("client_id") != "acog-cli" {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	g := s.grants[rr.grant]
	if g == nil || g.revoked {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	if !rr.rotatedAt.IsZero() {
		// re-presented rotated token: lost-response rule, only with
		// the same device key; any other reuse deletes the grant.
		succ := s.refresh[rr.successor]
		window := s.LostResponseWindow
		if window == 0 {
			window = 60 * time.Second
		}
		if jkt == g.jkt && s.Now().Sub(rr.rotatedAt) <= window && succ != nil && succ.rotatedAt.IsZero() && g.current == rr.successor {
			delete(s.refresh, rr.successor)
		} else {
			g.revoked = true
			oauthErr(w, 400, "invalid_grant", "refresh token reuse")
			return
		}
	}
	if jkt != g.jkt {
		oauthErr(w, 400, "invalid_grant", "device key")
		return
	}
	nrt := s.newRefresh(g)
	rr.rotatedAt = s.Now()
	rr.successor = nrt
	s.SigninRefreshs++
	tok, life := s.mint(g.id)
	s.writeToken(w, tok, life, nrt)
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthErr(w, 400, "invalid_request", "")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.verifyDPoP(w, r, s.URL+"/v1/federation/revoke"); !ok {
		return
	}
	s.LastRevoked = r.PostForm.Get("token")
	if rr := s.refresh[r.PostForm.Get("token")]; rr != nil {
		if g := s.grants[rr.grant]; g != nil {
			g.revoked = true
			for t, rec := range s.tokens {
				if rec.grant == g.id {
					rec.revoked = true
					_ = t
				}
			}
		}
	}
	w.WriteHeader(200)
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code       string   `json:"code"`
		PublicJWK  jose.JWK `json:"public_jwk"`
		Proof      string   `json:"proof"`
		KeyStorage string   `json:"key_storage"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&in); err != nil {
		oauthErr(w, 400, "invalid_request", "")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ec := s.enrCodes[in.Code]
	if ec == nil || ec.used {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	pub, err := in.PublicJWK.PublicKey()
	if err != nil {
		oauthErr(w, 400, "invalid_request", "")
		return
	}
	p, err := jose.Parse(in.Proof)
	sum := sha256.Sum256([]byte(in.Code))
	if err != nil || p.Verify(pub) != nil || p.Header["typ"] != "acog-enroll+jwt" ||
		p.Header["kid"] != in.PublicJWK.Thumbprint() || p.Claims["aud"] != "acog:fdr:"+ec.ruleID+":enroll" ||
		p.Claims["code_hash"] != jose.B64().EncodeToString(sum[:]) {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	ec.used = true
	s.EnrollKeyStorage = in.KeyStorage
	l := &lineage{id: "lin_" + jose.RandomID(6), current: in.PublicJWK, previous: map[string]time.Time{}, children: map[string]string{},
		keys: map[string]jose.JWK{in.PublicJWK.Thumbprint(): in.PublicJWK}}
	s.lineages[l.id] = l
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"organization_id": s.OrgID, "federation_rule_id": or(s.EnrollRule, ec.ruleID), "lineage_id": or(s.EnrollLineage, l.id),
		"audience": or(s.EnrollAudience, s.Audience), "kid": or(s.EnrollKid, in.PublicJWK.Thumbprint()), "rollover_interval_seconds": orInt(s.EnrollInterval, 86400),
	})
}

// DropNextRollover makes the next rollover succeed server-side but lose its response.
func (s *Server) DropNextRollover() { s.mu.Lock(); s.dropRollover = true; s.mu.Unlock() }

func (s *Server) handleRollover(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OrgID        string   `json:"organization_id"`
		RuleID       string   `json:"federation_rule_id"`
		LineageID    string   `json:"lineage_id"`
		NewPublicJWK jose.JWK `json:"new_public_jwk"`
		Assertion    string   `json:"assertion"`
		NewKeyProof  string   `json:"new_key_proof"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&in); err != nil {
		oauthErr(w, 400, "invalid_request", "")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lineages[in.LineageID]
	if l == nil || l.quarant {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	a, err1 := jose.Parse(in.Assertion)
	np, err2 := jose.Parse(in.NewKeyProof)
	newPub, err3 := in.NewPublicJWK.PublicKey()
	if err1 != nil || err2 != nil || err3 != nil {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	newKid := in.NewPublicJWK.Thumbprint()
	parentKid, _ := a.Header["kid"].(string)
	aud := "acog:fdr:" + in.RuleID + ":rollover"
	if np.Verify(newPub) != nil || np.Claims["aud"] != aud || np.Claims["parent_kid"] != parentKid ||
		np.Claims["jti"] != a.Claims["jti"] || a.Claims["new_kid"] != newKid || a.Claims["aud"] != aud ||
		a.Header["typ"] != "acog-rollover+jwt" || np.Header["typ"] != "acog-rollover+jwt" {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	// idempotent retry: the parent already rolled to exactly this key
	if s.RefuseRollovers {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	if child, ok := l.children[parentKid]; ok {
		if child == newKid && s.RefuseRolloverResend {
			oauthErr(w, 400, "invalid_grant", "")
			return
		}
		if child == newKid {
			parent := l.keys[parentKid]
			if pk, err := parent.PublicKey(); err == nil && a.Verify(pk) == nil {
				s.rolloverOK(w, newKid)
				return
			}
		}
		l.quarant = true // two different keys rolled from one parent: clone
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	if parentKid != l.current.Thumbprint() {
		if _, superseded := l.previous[parentKid]; superseded {
			l.quarant = true
		}
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	curPub, _ := l.current.PublicKey()
	if a.Verify(curPub) != nil {
		oauthErr(w, 400, "invalid_grant", "")
		return
	}
	l.keys[newKid] = in.NewPublicJWK
	l.previous[parentKid] = s.Now().Add(10 * time.Minute)
	l.children[parentKid] = newKid
	l.current = in.NewPublicJWK
	if s.dropRollover {
		s.dropRollover = false
		if hj, ok := w.(http.Hijacker); ok {
			c, _, _ := hj.Hijack()
			_ = c.Close()
			return
		}
	}
	s.rolloverOK(w, newKid)
}

func (s *Server) rolloverOK(w http.ResponseWriter, kid string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"kid": kid,
		"previous_valid_until": s.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)})
}

// ExpireLineageGrace ends the grace period of every superseded key.
func (s *Server) ExpireLineageGrace() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lineages {
		for k := range l.previous {
			l.previous[k] = s.Now().Add(-time.Second)
		}
	}
}

// String helps debugging.
func (s *Server) String() string { return fmt.Sprintf("fakegw(%s)", s.URL) }

// Set mutates the fake's knobs under its lock (tests run it concurrently).
func (s *Server) Set(f func(*Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

// Get reads a value under the lock.
func Get[T any](s *Server, f func(*Server) T) T {
	s.mu.Lock()
	defer s.mu.Unlock()
	return f(s)
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func orInt(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}
