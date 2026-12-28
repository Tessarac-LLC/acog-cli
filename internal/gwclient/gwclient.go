// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package gwclient talks to the ACOG gateway: the gateway-auth token, enrol,
// rollover and revoke endpoints, and the data plane's token-status endpoint.
//
// Every call has its own deadline, never follows a redirect (a redirect could
// send a credential to another host), caps the response size, and never puts a
// token in an error message.
package gwclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Tessarac-LLC/acog-cli/internal/jose"
)

// GrantJWTBearer is RFC 7523's grant type.
const GrantJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// ClientID is the first-party sign-in client.
const ClientID = "acog-cli"

const maxBody = 64 << 10

// Client is a gateway client for one gateway base URL.
type Client struct {
	Base      string // normalized gateway URL, no trailing slash
	HTTP      *http.Client
	UserAgent string
}

// New returns a client with the helper's defaults.
func New(base, userAgent string) *Client {
	return &Client{
		Base:      strings.TrimRight(base, "/"),
		UserAgent: userAgent,
		HTTP: &http.Client{
			Timeout: 12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// TokenResponse is an OAuth token response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// Error is a refused or failed request. It never contains a credential.
type Error struct {
	Status      int
	Code        string // OAuth error code, e.g. invalid_grant
	Description string
	RetryAfter  time.Duration
}

func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "gateway answered %d", e.Status)
	if e.Code != "" {
		fmt.Fprintf(&b, " %s", e.Code)
	}
	if e.Description != "" {
		fmt.Fprintf(&b, ": %s", e.Description)
	}
	if e.RetryAfter > 0 {
		fmt.Fprintf(&b, " (retry after %s)", e.RetryAfter)
	}
	return b.String()
}

// IsCode reports whether err is a gateway error with the given OAuth code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// TransportError is a request that got no complete answer (connection
// refused or reset, timeout, response cut off). The request may or may not
// have reached the server.
type TransportError struct{ Err error }

func (e *TransportError) Error() string { return "gateway request failed: " + e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

// Retryable reports whether the request may succeed if retried: 429, 5xx, or
// a transport failure. Local errors (not signed in, unreadable files, bad
// configuration) are not retryable.
func Retryable(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.Status == 429 || e.Status >= 500
	}
	var te *TransportError
	return errors.As(err, &te)
}

// Clean makes server-supplied text safe to print: control characters (which
// include terminal escape sequences) become spaces, and length is capped.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func (c *Client) url(path string) string { return c.Base + path }

func (c *Client) do(ctx context.Context, req *http.Request) (*http.Response, []byte, error) {
	req = req.WithContext(ctx)
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// url.Error includes the URL only; no credential is ever in a URL.
		return nil, nil, &TransportError{Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, nil, &TransportError{Err: err}
	}
	if len(body) > maxBody {
		return nil, nil, errors.New("gateway response too large")
	}
	return resp, body, nil
}

func errorFrom(resp *http.Response, body []byte) *Error {
	e := &Error{Status: resp.StatusCode}
	var oe struct {
		Error            any    `json:"error"`
		ErrorDescription string `json:"error_description"`
		Status           string `json:"status"`
	}
	if json.Unmarshal(body, &oe) == nil {
		switch v := oe.Error.(type) {
		case string:
			e.Code = v
		case map[string]any: // control-plane {"error":{"type","message"}} shape
			if t, ok := v["type"].(string); ok {
				e.Code = t
			}
			if m, ok := v["message"].(string); ok {
				e.Description = m
			}
		}
		if oe.ErrorDescription != "" {
			e.Description = oe.ErrorDescription
		}
	}
	e.Code = Clean(e.Code)
	e.Description = Clean(e.Description)
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if s, err := strconv.Atoi(ra); err == nil && s >= 0 && s <= 3600 {
			e.RetryAfter = time.Duration(s) * time.Second
		}
	}
	return e
}

func parseToken(resp *http.Response, body []byte) (*TokenResponse, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, errorFrom(resp, body)
	}
	var t TokenResponse
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, errors.New("gateway token response is not JSON")
	}
	if !strings.HasPrefix(t.AccessToken, "acog_") || len(t.AccessToken) > 512 {
		return nil, errors.New("gateway token response has no ACOG access token")
	}
	if !strings.EqualFold(t.TokenType, "bearer") {
		return nil, fmt.Errorf("gateway token response has token_type %q, want Bearer", Clean(t.TokenType))
	}
	if t.ExpiresIn <= 0 || t.ExpiresIn > 24*3600 {
		return nil, fmt.Errorf("gateway token response has expires_in %d", t.ExpiresIn)
	}
	return &t, nil
}

// ExchangeJWT exchanges an assertion (RFC 7523, Anthropic-compatible JSON).
func (c *Client) ExchangeJWT(ctx context.Context, assertion, ruleID, orgID string) (*TokenResponse, error) {
	if ruleID == "" || orgID == "" {
		return nil, errors.New("federation rule id and organization id are required (configure the profile or set ACOG_FEDERATION_RULE_ID / ACOG_ORGANIZATION_ID)")
	}
	b, _ := json.Marshal(map[string]string{
		"grant_type":         GrantJWTBearer,
		"assertion":          assertion,
		"federation_rule_id": ruleID,
		"organization_id":    orgID,
	})
	req, _ := http.NewRequest(http.MethodPost, c.url("/v1/oauth/token"), bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, body, err := c.do(ctx, req)
	if err != nil {
		return nil, err
	}
	return parseToken(resp, body)
}

// DPoP produces RFC 9449 proofs with one device key and remembers the latest
// server nonce.
type DPoP struct {
	Key   *ecdsa.PrivateKey
	mu    sync.Mutex
	nonce string
	now   func() time.Time
}

// NewDPoP wraps a device key.
func NewDPoP(k *ecdsa.PrivateKey) *DPoP { return &DPoP{Key: k, now: time.Now} }

// Thumbprint is the device key's RFC 7638 thumbprint (the jkt).
func (d *DPoP) Thumbprint() string {
	j, _ := jose.PublicJWK(&d.Key.PublicKey)
	return j.Thumbprint()
}

// Proof builds a proof for htm/htu with the current nonce.
func (d *DPoP) Proof(htm, htu string) (string, error) {
	j, err := jose.PublicJWK(&d.Key.PublicKey)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	nonce := d.nonce
	d.mu.Unlock()
	claims := map[string]any{"jti": jose.RandomID(16), "htm": htm, "htu": htu, "iat": d.now().Unix()}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	return jose.Sign(d.Key, map[string]any{"typ": "dpop+jwt", "jwk": j}, claims)
}

func (d *DPoP) observe(resp *http.Response) {
	if n := resp.Header.Get("DPoP-Nonce"); n != "" && len(n) <= 512 {
		d.mu.Lock()
		d.nonce = n
		d.mu.Unlock()
	}
}

// postDPoP posts a form with a DPoP proof (see sendDPoP).
func (c *Client) postDPoP(ctx context.Context, d *DPoP, path string, form url.Values) (*http.Response, []byte, error) {
	return c.sendDPoP(ctx, d, path, "application/x-www-form-urlencoded", []byte(form.Encode()))
}

// postDPoPJSON posts a JSON body with a DPoP proof (see sendDPoP).
func (c *Client) postDPoPJSON(ctx context.Context, d *DPoP, path string, in any) (*http.Response, []byte, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	return c.sendDPoP(ctx, d, path, "application/json", b)
}

// sendDPoP posts body with a DPoP proof, retrying once if the server asks for
// a nonce (RFC 9449 §8).
func (c *Client) sendDPoP(ctx context.Context, d *DPoP, path, contentType string, body []byte) (*http.Response, []byte, error) {
	target := c.url(path)
	for attempt := 0; ; attempt++ {
		proof, err := d.Proof(http.MethodPost, target)
		if err != nil {
			return nil, nil, err
		}
		req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("DPoP", proof)
		resp, rbody, err := c.do(ctx, req)
		if err != nil {
			return nil, nil, err
		}
		d.observe(resp)
		if attempt == 0 && (resp.StatusCode == 400 || resp.StatusCode == 401) &&
			resp.Header.Get("DPoP-Nonce") != "" && errorFrom(resp, rbody).Code == "use_dpop_nonce" {
			continue
		}
		return resp, rbody, nil
	}
}

// signinToken validates a sign-in token response: an access token and a
// refresh token for the new grant.
func signinToken(resp *http.Response, body []byte) (*TokenResponse, error) {
	t, err := parseToken(resp, body)
	if err != nil {
		return nil, err
	}
	if !validRefresh(t.RefreshToken) {
		return nil, errors.New("gateway sign-in response has no refresh token")
	}
	return t, nil
}

// LoginStart is the answer to POST /v1/federation/login/email. The gateway
// answers the same way whether or not the address has an account.
type LoginStart struct {
	LoginID   string `json:"login_id"`
	ExpiresIn int64  `json:"expires_in"`
}

// StartEmailLogin asks the gateway to email a sign-in code.
func (c *Client) StartEmailLogin(ctx context.Context, email string) (*LoginStart, error) {
	resp, body, err := c.postJSON(ctx, "/v1/federation/login/email", map[string]string{"email": email})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errorFrom(resp, body)
	}
	var out LoginStart
	if json.Unmarshal(body, &out) != nil || out.LoginID == "" || len(out.LoginID) > 512 {
		return nil, errors.New("gateway sign-in answer has no login id")
	}
	return &out, nil
}

// Membership is one organization the signing-in user belongs to.
type Membership struct {
	OrgID   string `json:"org_id"`
	OrgName string `json:"org_name"`
	CanUse  bool   `json:"can_use"`
	Reason  string `json:"reason"`
}

// VerifyRequest is the body of POST /v1/federation/login/email/verify.
type VerifyRequest struct {
	LoginID    string `json:"login_id"`
	Code       string `json:"code"`
	TOTPCode   string `json:"totp_code,omitempty"`
	OrgID      string `json:"org_id,omitempty"`
	KeyStorage string `json:"key_storage,omitempty"`
}

// LoginRefusal is a verify answer that asks for more (mfa_required,
// org_selection_required, sso_required) or refuses (invalid_grant, …).
type LoginRefusal struct {
	Err         *Error
	Memberships []Membership
}

func (e *LoginRefusal) Error() string { return e.Err.Error() }
func (e *LoginRefusal) Unwrap() error { return e.Err }

// VerifyEmailLogin submits the emailed code (and a TOTP code or organization
// when the gateway asked for one), bound to the device key by DPoP.
func (c *Client) VerifyEmailLogin(ctx context.Context, d *DPoP, in VerifyRequest) (*TokenResponse, error) {
	resp, body, err := c.postDPoPJSON(ctx, d, "/v1/federation/login/email/verify", in)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		return signinToken(resp, body)
	}
	r := &LoginRefusal{Err: errorFrom(resp, body)}
	var m struct {
		Memberships []Membership `json:"memberships"`
	}
	if json.Unmarshal(body, &m) == nil && len(m.Memberships) <= 200 {
		for _, x := range m.Memberships {
			x.OrgID, x.OrgName, x.Reason = Clean(x.OrgID), Clean(x.OrgName), Clean(x.Reason)
			r.Memberships = append(r.Memberships, x)
		}
	}
	return nil, r
}

// DeviceGrant is the device authorization grant type (RFC 8628).
const DeviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// DeviceAuth is an RFC 8628 device authorization response.
type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

// StartDeviceLogin begins a device sign-in bound to the device key.
func (c *Client) StartDeviceLogin(ctx context.Context, d *DPoP, keyStorage string) (*DeviceAuth, error) {
	in := map[string]string{"client_id": ClientID, "scope": "gateway:proxy", "dpop_jkt": d.Thumbprint()}
	if keyStorage != "" {
		in["key_storage"] = keyStorage
	}
	resp, body, err := c.postDPoPJSON(ctx, d, "/v1/federation/device/authorize", in)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errorFrom(resp, body)
	}
	var a DeviceAuth
	if json.Unmarshal(body, &a) != nil || a.DeviceCode == "" || len(a.DeviceCode) > 512 ||
		a.UserCode == "" || len(a.UserCode) > 32 || a.ExpiresIn <= 0 || a.ExpiresIn > 3600 || a.Interval < 0 || a.Interval > 60 {
		return nil, errors.New("gateway device sign-in answer is incomplete")
	}
	if !httpsOrLoopback(a.VerificationURI) {
		return nil, errors.New("gateway device sign-in answer has no usable verification URL")
	}
	if a.VerificationURIComplete != "" && !httpsOrLoopback(a.VerificationURIComplete) {
		a.VerificationURIComplete = ""
	}
	a.UserCode = Clean(a.UserCode)
	return &a, nil
}

// PollDeviceLogin asks once whether the device sign-in was approved. Pending
// answers come back as *Error with Code authorization_pending or slow_down.
func (c *Client) PollDeviceLogin(ctx context.Context, d *DPoP, deviceCode string) (*TokenResponse, error) {
	resp, body, err := c.postDPoP(ctx, d, "/v1/oauth/token", url.Values{
		"grant_type":  {DeviceGrant},
		"device_code": {deviceCode},
		"client_id":   {ClientID},
	})
	if err != nil {
		return nil, err
	}
	return signinToken(resp, body)
}

// httpsOrLoopback accepts the URLs a user may be told to open: https, or http
// on a loopback host (tests, local development).
func httpsOrLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || len(raw) > 2048 {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	h := u.Hostname()
	return u.Scheme == "http" && (h == "127.0.0.1" || h == "localhost" || h == "::1")
}

// Refresh rotates a refresh token. A 200 answer whose access token fails
// validation still returns the rotated refresh token (with the error), so the
// caller can store it: the old one is spent, and re-presenting it later would
// be treated as reuse and end the sign-in.
func (c *Client) Refresh(ctx context.Context, d *DPoP, refreshToken string) (*TokenResponse, error) {
	resp, body, err := c.postDPoP(ctx, d, "/v1/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {ClientID},
	})
	if err != nil {
		return nil, err
	}
	t, err := parseToken(resp, body)
	if err != nil {
		if resp.StatusCode == http.StatusOK {
			var partial TokenResponse
			if json.Unmarshal(body, &partial) == nil && validRefresh(partial.RefreshToken) {
				return &TokenResponse{RefreshToken: partial.RefreshToken}, err
			}
		}
		return nil, err
	}
	if !validRefresh(t.RefreshToken) {
		return nil, errors.New("gateway refresh response has no rotated refresh token")
	}
	return t, nil
}

func validRefresh(rt string) bool { return strings.HasPrefix(rt, "acog_grt_") && len(rt) <= 512 }

// Revoke ends a sign-in grant (RFC 7009 shape). Unknown tokens are success.
func (c *Client) Revoke(ctx context.Context, d *DPoP, refreshToken string) error {
	resp, body, err := c.postDPoP(ctx, d, "/v1/federation/revoke", url.Values{
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
		"client_id":       {ClientID},
	})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return errorFrom(resp, body)
	}
	return nil
}

// Status values of GET /v1/token/status.
const (
	StatusActive      = "active"
	StatusRevoked     = "revoked"
	StatusUnavailable = "unavailable"
)

// TokenStatus asks the data plane whether token is still good. Any answer other
// than a well-formed active/revoked (store error, network error, unexpected
// shape) is "unavailable": the caller keeps its cached token, which still dies
// on schedule.
func (c *Client) TokenStatus(ctx context.Context, token string) string {
	req, _ := http.NewRequest(http.MethodGet, c.url("/v1/token/status"), nil)
	req.Header.Set("x-acog-key", token)
	resp, body, err := c.do(ctx, req)
	if err != nil {
		return StatusUnavailable
	}
	var s struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(body, &s) != nil {
		return StatusUnavailable
	}
	if resp.StatusCode == http.StatusOK && (s.Status == StatusActive || s.Status == StatusRevoked) {
		return s.Status
	}
	return StatusUnavailable
}

// EnrollRequest is the body of POST /v1/federation/enroll.
type EnrollRequest struct {
	Code      string   `json:"code"`
	PublicJWK jose.JWK `json:"public_jwk"`
	Proof     string   `json:"proof"`
	// KeyStorage is where the host key lives, in the gateway's vocabulary.
	KeyStorage string `json:"key_storage"`
}

// EnrollResponse is its answer.
type EnrollResponse struct {
	OrgID                   string `json:"organization_id"`
	RuleID                  string `json:"federation_rule_id"`
	LineageID               string `json:"lineage_id"`
	Audience                string `json:"audience"`
	Kid                     string `json:"kid"`
	RolloverIntervalSeconds int64  `json:"rollover_interval_seconds"`
}

func (c *Client) postJSON(ctx context.Context, path string, in any) (*http.Response, []byte, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	req, _ := http.NewRequest(http.MethodPost, c.url(path), bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return c.do(ctx, req)
}

// Enroll registers a host key with a one-time code.
func (c *Client) Enroll(ctx context.Context, in EnrollRequest) (*EnrollResponse, error) {
	resp, body, err := c.postJSON(ctx, "/v1/federation/enroll", in)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, errorFrom(resp, body)
	}
	var out EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("gateway enrol response is not JSON")
	}
	if out.OrgID == "" || out.RuleID == "" || out.LineageID == "" || out.Audience == "" {
		return nil, errors.New("gateway enrol response is missing organization, rule, lineage or audience")
	}
	return &out, nil
}

// RolloverRequest is the body of POST /v1/federation/rollover.
type RolloverRequest struct {
	OrgID        string   `json:"organization_id"`
	RuleID       string   `json:"federation_rule_id"`
	LineageID    string   `json:"lineage_id"`
	NewPublicJWK jose.JWK `json:"new_public_jwk"`
	Assertion    string   `json:"assertion"`
	NewKeyProof  string   `json:"new_key_proof"`
}

// RolloverResponse is its answer.
type RolloverResponse struct {
	Kid                string `json:"kid"`
	PreviousValidUntil string `json:"previous_valid_until"`
}

// Rollover registers the next key of a lineage.
func (c *Client) Rollover(ctx context.Context, in RolloverRequest) (*RolloverResponse, error) {
	resp, body, err := c.postJSON(ctx, "/v1/federation/rollover", in)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, errorFrom(resp, body)
	}
	var out RolloverResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("gateway rollover response is not JSON")
	}
	return &out, nil
}
