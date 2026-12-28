// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package fakegw is an in-process stand-in for the ACOG gateway used by the
// helper's tests: gateway-auth's token, email and device sign-in, revoke,
// enrol and rollover endpoints, a stand-in identity provider (accounts,
// emailed codes, TOTP, memberships, SSO), and the data plane's token status
// and model routes.
//
// It verifies what the real server must verify (DPoP proofs and nonces, key
// binding of sign-in codes,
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
	"strconv"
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
	logins   map[string]*emailLogin
	devices  map[string]*deviceAuth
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
	// Accounts are the identity provider's users, by email.
	Accounts map[string]*Account
	mailbox  map[string]string // email -> last sign-in code sent
	// emailWrong counts refused codes per address across every login.
	emailWrong map[string]int
	// LoginRateLimited makes POST /v1/federation/login/email answer 429.
	LoginRateLimited bool
	// VerifyBusy holds answers verify gives before evaluating any code, in
	// order: a status (503 temporarily_unavailable or 429 rate_limited) and a
	// Retry-After in seconds (0 for none). VerifyCalls counts verify requests.
	VerifyBusy  []Busy
	VerifyCalls int
	// BusyAfterUse makes the next busy answer also use up the login's code,
	// as when the identity service accepted it but the gateway failed to
	// record that (codes are single use).
	BusyAfterUse bool
	// DenyReason is the error_description of a denied device poll ("" sends none).
	DenyReason string
	// NoEmailLogin models a gateway without email sign-in (self-host): every
	// address gets sso_required.
	NoEmailLogin bool
	// DeviceInterval is the poll interval the device flow announces (seconds).
	DeviceInterval int
	// SlowDownNext answers the next device poll with slow_down.
	SlowDownNext bool
	// DevicePolls counts device-flow token requests.
	DevicePolls int
	// LoginOrg is the organization the last sign-in was issued for.
	LoginOrg string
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
	// LoginKeyStorage and EnrollKeyStorage record key_storage from the last
	// sign-in (email or device) and enrolment.
	LoginKeyStorage, EnrollKeyStorage string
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
		tokens: map[string]*token{}, logins: map[string]*emailLogin{}, devices: map[string]*deviceAuth{},
		Accounts: map[string]*Account{}, mailbox: map[string]string{}, emailWrong: map[string]int{}, grants: map[string]*grant{},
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
	case "/v1/federation/login/email":
		s.handleLoginEmail(w, r)
	case "/v1/federation/login/email/verify":
		s.handleLoginVerify(w, r)
	case "/v1/federation/device/authorize":
		s.handleDeviceAuthorize(w, r)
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
	case deviceGrant:
		s.deviceToken(w, r, form)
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

// ---- sign-in (email code, TOTP, organization choice, SSO, device flow) ----

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// Account is a user of the stand-in identity provider.
type Account struct {
	TOTP        string // the expected authenticator code; empty = no second factor
	SSO         bool   // the organization enforces SSO (email codes refused)
	Memberships []Membership
}

// Membership is one organization of an account.
type Membership struct {
	OrgID, OrgName string
	CanUse         bool
	Reason         string
}

// Busy is one verify answer given before any code is evaluated.
type Busy struct{ Status, RetryAfter int }

type emailLogin struct {
	email   string
	code    string
	expires time.Time
	wrong   int
	used    bool
}

type deviceAuth struct {
	userCode   string
	jkt        string
	keyStorage string
	expires    time.Time
	approved   bool
	denied     bool
	org        string
	used       bool
}

// AddAccount registers an identity-provider user.
func (s *Server) AddAccount(email string, a *Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Accounts[email] = a
}

// Mailbox returns the last sign-in code emailed to email ("" if none).
func (s *Server) Mailbox(email string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mailbox[email]
}

// LastUserCode returns the most recent unexpired device user code.
func (s *Server) LastUserCode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last *deviceAuth
	for _, d := range s.devices {
		if last == nil || d.expires.After(last.expires) {
			last = d
		}
	}
	if last == nil {
		return ""
	}
	return last.userCode
}

// ApproveDevice approves a device sign-in for org, as the console page would.
func (s *Server) ApproveDevice(userCode, org string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.userCode == userCode && !d.used {
			d.approved, d.org = true, org
			return true
		}
	}
	return false
}

// DenyDevice denies a device sign-in.
func (s *Server) DenyDevice(userCode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.userCode == userCode {
			d.denied = true
		}
	}
}

// ExpireDevices makes every device code expire.
func (s *Server) ExpireDevices() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		d.expires = s.Now().Add(-time.Second)
	}
}

// DeviceKeyStorage returns the key_storage sent with the last device sign-in.
func (s *Server) DeviceKeyStorage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		return d.keyStorage
	}
	return ""
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		oauthErr(w, 405, "invalid_request", "POST only")
		return false
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		oauthErr(w, 415, "invalid_request", "application/json only")
		return false
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(v); err != nil {
		oauthErr(w, 400, "invalid_request", "bad json")
		return false
	}
	return true
}

func (s *Server) handleLoginEmail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.LoginRateLimited {
		w.Header().Set("Retry-After", "30")
		oauthErr(w, 429, "slow_down", "too many sign-in requests")
		return
	}
	if !strings.Contains(in.Email, "@") {
		oauthErr(w, 400, "invalid_request", "email")
		return
	}
	if s.NoEmailLogin {
		oauthErr(w, 400, "sso_required", "")
		return
	}
	id := "lgn_" + jose.RandomID(12)
	l := &emailLogin{email: in.Email, expires: s.Now().Add(10 * time.Minute)}
	// Unknown addresses get the same answer and no email (no enumeration).
	if _, ok := s.Accounts[in.Email]; ok {
		n, _ := jose.B64().DecodeString(jose.RandomID(4))
		l.code = fmt.Sprintf("%06d", (int(n[0])<<16|int(n[1])<<8|int(n[2]))%1000000)
		s.mailbox[in.Email] = l.code
	}
	s.logins[id] = l
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"login_id": id, "expires_in": 600})
}

func (s *Server) handleLoginVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		LoginID    string `json:"login_id"`
		Code       string `json:"code"`
		TOTPCode   string `json:"totp_code"`
		OrgID      string `json:"org_id"`
		KeyStorage string `json:"key_storage"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	jkt, ok := s.verifyDPoP(w, r, s.URL+"/v1/federation/login/email/verify")
	if !ok {
		return
	}
	s.VerifyCalls++
	if len(s.VerifyBusy) > 0 {
		b := s.VerifyBusy[0]
		s.VerifyBusy = s.VerifyBusy[1:]
		if l := s.logins[in.LoginID]; l != nil && s.BusyAfterUse {
			s.BusyAfterUse = false
			l.code = "used-up"
		}
		if b.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(b.RetryAfter))
		}
		code := "temporarily_unavailable"
		if b.Status == 429 {
			code = "rate_limited"
		}
		oauthErr(w, b.Status, code, "")
		return
	}
	// One description for a wrong code, an expired code and an unknown email
	// (no enumeration); wrong email and authenticator codes share 5 attempts,
	// after which the login is dead.
	const generic, tooMany = "the code is wrong or has expired", "too many attempts; request a new code"
	refuse := func(l *emailLogin) {
		if l != nil {
			l.wrong++
			// A second limit per address across every login (20 a day on the
			// real gateway) stops guessing spread over many logins.
			s.emailWrong[l.email]++
			if s.emailWrong[l.email] >= 20 {
				oauthErr(w, 400, "email_login_paused", "email sign-in is paused for this address; run acog login --device")
				return
			}
			if l.wrong >= 5 {
				oauthErr(w, 400, "invalid_grant", tooMany)
				return
			}
		}
		oauthErr(w, 400, "invalid_grant", generic)
	}
	l := s.logins[in.LoginID]
	if l != nil && s.emailWrong[l.email] >= 20 {
		oauthErr(w, 400, "email_login_paused", "email sign-in is paused for this address; run acog login --device")
		return
	}
	if l != nil && l.wrong >= 5 {
		oauthErr(w, 400, "invalid_grant", tooMany)
		return
	}
	if l == nil || l.used || !s.Now().Before(l.expires) {
		oauthErr(w, 400, "invalid_grant", generic)
		return
	}
	if l.code == "" || subtle.ConstantTimeCompare([]byte(in.Code), []byte(l.code)) != 1 {
		refuse(l)
		return
	}
	acct := s.Accounts[l.email]
	if acct.SSO {
		oauthErr(w, 400, "sso_required", "your organization signs in with SSO")
		return
	}
	if acct.TOTP != "" {
		if in.TOTPCode == "" {
			oauthErr(w, 400, "mfa_required", "")
			return
		}
		if in.TOTPCode != acct.TOTP {
			refuse(l)
			return
		}
	}
	org, ok := pickOrg(acct.Memberships, in.OrgID)
	if !ok {
		ms := []map[string]any{}
		for _, m := range acct.Memberships {
			ms = append(ms, map[string]any{"org_id": m.OrgID, "org_name": m.OrgName, "can_use": m.CanUse, "reason": m.Reason})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "org_selection_required", "memberships": ms})
		return
	}
	l.used = true
	s.LoginKeyStorage, s.LoginOrg = in.KeyStorage, org
	g := &grant{id: "ogr_" + jose.RandomID(6), jkt: jkt}
	s.grants[g.id] = g
	rt := s.newRefresh(g)
	tok, life := s.mint(g.id)
	s.writeToken(w, tok, life, rt)
}

// pickOrg resolves the organization: the one asked for if usable, else the
// only usable one when nothing was asked.
func pickOrg(ms []Membership, asked string) (string, bool) {
	var usable []string
	for _, m := range ms {
		if m.CanUse {
			if m.OrgID == asked {
				return asked, true
			}
			usable = append(usable, m.OrgID)
		}
	}
	if asked == "" && len(usable) == 1 {
		return usable[0], true
	}
	return "", false
}

func (s *Server) handleDeviceAuthorize(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ClientID   string `json:"client_id"`
		Scope      string `json:"scope"`
		DPoPJKT    string `json:"dpop_jkt"`
		KeyStorage string `json:"key_storage"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	jkt, ok := s.verifyDPoP(w, r, s.URL+"/v1/federation/device/authorize")
	if !ok {
		return
	}
	if in.ClientID != "acog-cli" || in.Scope != "gateway:proxy" || (in.DPoPJKT != "" && in.DPoPJKT != jkt) {
		oauthErr(w, 400, "invalid_request", "client_id, scope or dpop_jkt")
		return
	}
	const alphabet = "BCDFGHJKLMNPQRSTVWXZ"
	raw, _ := jose.B64().DecodeString(jose.RandomID(8))
	var uc strings.Builder
	for i, b := range raw[:8] {
		if i == 4 {
			uc.WriteByte('-')
		}
		uc.WriteByte(alphabet[int(b)%len(alphabet)])
	}
	dc := "acog_dvc_" + jose.RandomID(24)
	s.devices[dc] = &deviceAuth{userCode: uc.String(), jkt: jkt, keyStorage: in.KeyStorage, expires: s.Now().Add(10 * time.Minute)}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device_code": dc, "user_code": uc.String(),
		"verification_uri":          s.URL + "/device",
		"verification_uri_complete": s.URL + "/device?user_code=" + uc.String(),
		"expires_in":                600, "interval": s.DeviceInterval,
	})
}

func (s *Server) deviceToken(w http.ResponseWriter, r *http.Request, f url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.DevicePolls++
	jkt, ok := s.verifyDPoP(w, r, s.URL+"/v1/oauth/token")
	if !ok {
		return
	}
	d := s.devices[f.Get("device_code")]
	switch {
	case d == nil || d.used || f.Get("client_id") != "acog-cli":
		oauthErr(w, 400, "invalid_grant", "")
	case d.jkt != jkt:
		oauthErr(w, 400, "invalid_dpop_proof", "not the key the device code was issued to")
	case !s.Now().Before(d.expires):
		oauthErr(w, 400, "expired_token", "")
	case d.denied:
		oauthErr(w, 400, "access_denied", s.DenyReason)
	case s.SlowDownNext:
		s.SlowDownNext = false
		oauthErr(w, 400, "slow_down", "")
	case !d.approved:
		oauthErr(w, 400, "authorization_pending", "")
	default:
		d.used = true
		s.LoginKeyStorage, s.LoginOrg = d.keyStorage, d.org
		g := &grant{id: "ogr_" + jose.RandomID(6), jkt: jkt}
		s.grants[g.id] = g
		rt := s.newRefresh(g)
		tok, life := s.mint(g.id)
		s.writeToken(w, tok, life, rt)
	}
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
