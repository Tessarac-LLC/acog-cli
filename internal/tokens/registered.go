// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package tokens

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fsutil"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
)

// Registered-key state on disk. The host key is a software P-256
// key in an owner-only file: <config>/registered/<profile>/{current,pending}.pem
// plus state.json. Writes are fsynced and atomically renamed.

// RegState is the lineage a host belongs to.
type RegState struct {
	OrgID            string    `json:"organization_id"`
	RuleID           string    `json:"federation_rule_id"`
	LineageID        string    `json:"lineage_id"`
	Audience         string    `json:"audience"`
	Kid              string    `json:"kid"`
	RolloverInterval int64     `json:"rollover_interval_seconds"`
	KeyCreatedAt     time.Time `json:"key_created_at"`
	// Gateway is the gateway the host enrolled with; the host key signs only
	// for it.
	Gateway string `json:"gateway"`
}

// idPattern is the shape of organization, rule and lineage ids.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// MinRollover is the shortest rollover interval the spec allows (1 h).
const MinRollover = time.Hour

func regDir(d config.Dirs, profile string) string {
	return filepath.Join(d.Config, "registered", profile)
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := fsutil.CheckPrivateFile(path); err != nil {
		return nil, err
	}
	return jose.ParsePrivateKey(b)
}

func writeKey(path string, k *ecdsa.PrivateKey) error {
	b, err := jose.MarshalPrivateKey(k)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, b, 0o600)
}

// LoadRegState reads the host's lineage state.
func LoadRegState(d config.Dirs, profile string) (*RegState, error) {
	b, err := os.ReadFile(filepath.Join(regDir(d, profile), "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("this host is not enrolled for the profile: run `acog enroll --code …`")
	}
	if err != nil {
		return nil, err
	}
	var s RegState
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("registered-key state: %w", err)
	}
	return &s, nil
}

func saveRegState(d config.Dirs, profile string, s *RegState) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	return fsutil.WriteFileAtomic(filepath.Join(regDir(d, profile), "state.json"), b, 0o600)
}

// ruleFromCode reads rule_id from an enrolment code: the payload
// is code_id bytes 0–26, rule_id 26–52 (26-byte ASCII ids), expiry 52–60,
// random 60–76. The helper reads it only to bind its proof to the rule; the
// server checks the MAC and everything else.
func ruleFromCode(code string) (string, error) {
	rest, ok := strings.CutPrefix(code, "acog_enr_")
	payload, mac, ok2 := strings.Cut(rest, ".")
	if !ok || !ok2 || mac == "" {
		return "", errors.New("that is not an ACOG enrolment code (acog_enr_…)")
	}
	raw, err := jose.B64().DecodeString(payload)
	if err != nil || len(raw) != 76 {
		return "", errors.New("enrolment code is damaged or incomplete; copy it again from the console")
	}
	rule := string(raw[26:52])
	if !strings.HasPrefix(rule, "fdr_") {
		return "", errors.New("enrolment code names no federation rule")
	}
	for _, c := range rule {
		if c <= ' ' || c > '~' {
			return "", errors.New("enrolment code is damaged")
		}
	}
	return rule, nil
}

// Enroll generates a host key and registers it with a one-time code.
func Enroll(ctx context.Context, d config.Dirs, profile string, c *gwclient.Client, code string, now time.Time) (*RegState, error) {
	code = strings.TrimSpace(code)
	ruleID, err := ruleFromCode(code)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(regDir(d, profile), "state.json")); err == nil {
		return nil, fmt.Errorf("this host is already enrolled for profile %q; use another --profile, or, after an admin has quarantined the old lineage, delete %s and enrol again", profile, regDir(d, profile))
	}
	k, err := jose.GenerateKey()
	if err != nil {
		return nil, err
	}
	pub, _ := jose.PublicJWK(&k.PublicKey)
	kid := pub.Thumbprint()
	sum := sha256.Sum256([]byte(code))
	proof, err := jose.Sign(k, map[string]any{"typ": "acog-enroll+jwt", "kid": kid}, map[string]any{
		"iss": "acog-cli", "aud": "acog:fdr:" + ruleID + ":enroll", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "jti": jose.RandomID(16),
		"code_hash": jose.B64().EncodeToString(sum[:]),
	})
	if err != nil {
		return nil, err
	}
	resp, err := c.Enroll(ctx, gwclient.EnrollRequest{Code: code, PublicJWK: pub, Proof: proof, KeyStorage: "file"})
	if err != nil {
		if gwclient.IsCode(err, "invalid_grant") {
			return nil, fmt.Errorf("%w: the code is unknown, used, expired or cancelled; ask an admin for a new one", err)
		}
		return nil, err
	}
	if resp.Kid != "" && resp.Kid != kid {
		return nil, errors.New("gateway registered a different key than the one sent")
	}
	for name, v := range map[string]string{"organization_id": resp.OrgID, "federation_rule_id": resp.RuleID, "lineage_id": resp.LineageID} {
		if !idPattern.MatchString(v) {
			return nil, fmt.Errorf("gateway enrolment answer has an invalid %s", name)
		}
	}
	if resp.RuleID != ruleID {
		return nil, errors.New("gateway enrolled the host under a different rule than the code names")
	}
	if au, err := url.Parse(resp.Audience); err != nil || au.Scheme != "https" || au.Host == "" || gwclient.Clean(resp.Audience) != resp.Audience {
		return nil, errors.New("gateway enrolment answer has an invalid audience")
	}
	if err := writeKey(filepath.Join(regDir(d, profile), "current.pem"), k); err != nil {
		return nil, err
	}
	interval := resp.RolloverIntervalSeconds
	if interval <= 0 {
		interval = 86400
	}
	interval = max(interval, int64(MinRollover/time.Second))
	st := &RegState{OrgID: resp.OrgID, RuleID: resp.RuleID, LineageID: resp.LineageID, Audience: resp.Audience,
		Kid: kid, RolloverInterval: interval, KeyCreatedAt: now, Gateway: c.Base}
	if err := saveRegState(d, profile, st); err != nil {
		return nil, err
	}
	return st, nil
}

// RegisteredFetcher signs an exchange assertion with the host key, rolling the
// key first when it is due.
type RegisteredFetcher struct {
	Profile string
	Dirs    config.Dirs
	Client  *gwclient.Client
	Now     func() time.Time
	Log     func(string)
}

func (r *RegisteredFetcher) ID() string { return "registered" }

func (r *RegisteredFetcher) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *RegisteredFetcher) log(s string) {
	if r.Log != nil {
		r.Log(s)
	}
}

func (r *RegisteredFetcher) Fetch(ctx context.Context) (*gwclient.TokenResponse, error) {
	st, err := LoadRegState(r.Dirs, r.Profile)
	if err != nil {
		return nil, err
	}
	if err := r.checkGateway(st); err != nil {
		return nil, err
	}
	if err := r.maybeRollover(ctx, st, false); err != nil {
		r.log("key rollover did not complete (" + err.Error() + "); using the current key")
	}
	st, err = LoadRegState(r.Dirs, r.Profile)
	if err != nil {
		return nil, err
	}
	k, err := readKey(filepath.Join(regDir(r.Dirs, r.Profile), "current.pem"))
	if err != nil {
		return nil, fmt.Errorf("read host key: %w", err)
	}
	t, err := r.exchange(ctx, st, k)
	if gwclient.IsCode(err, "invalid_grant") {
		return nil, fmt.Errorf("%w: the host key was refused; if an admin quarantined this lineage (for example after a VM clone), re-enrol with a new code", err)
	}
	return t, err
}

// checkGateway refuses to sign anything with the host key for a gateway other
// than the one the host enrolled with. Every path that signs with the host key
// (exchange, rollover) goes through it.
func (r *RegisteredFetcher) checkGateway(st *RegState) error {
	if st.Gateway != r.Client.Base {
		return fmt.Errorf("this host is enrolled with %s, not %s; use that gateway, or another --profile enrolled here", st.Gateway, r.Client.Base)
	}
	return nil
}

// exchange signs a 5-minute exchange assertion with k. The kid comes from the
// key itself, never from state.json, so a crash between promoting a key and
// saving state cannot mismatch them.
func (r *RegisteredFetcher) exchange(ctx context.Context, st *RegState, k *ecdsa.PrivateKey) (*gwclient.TokenResponse, error) {
	kj, _ := jose.PublicJWK(&k.PublicKey)
	now := r.now()
	a, err := jose.Sign(k, map[string]any{"typ": "acog-exchange+jwt", "kid": kj.Thumbprint()}, map[string]any{
		"iss": "acog:fdr:" + st.RuleID, "sub": st.LineageID, "aud": st.Audience,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": jose.RandomID(16),
	})
	if err != nil {
		return nil, err
	}
	return r.Client.ExchangeJWT(ctx, a, st.RuleID, st.OrgID)
}

// Rollover forces a key rollover now (acog enroll --rollover).
func (r *RegisteredFetcher) Rollover(ctx context.Context) error {
	st, err := LoadRegState(r.Dirs, r.Profile)
	if err != nil {
		return err
	}
	return r.maybeRollover(ctx, st, true)
}

// maybeRollover rolls the host key: save the next key as pending
// (fsync, atomic rename), register it signed by the current key, and promote it
// only after the server acknowledges. A pending key left by an interrupted run
// is re-sent first; the server treats the same pending key as idempotent.
func (r *RegisteredFetcher) maybeRollover(ctx context.Context, st *RegState, force bool) error {
	if err := r.checkGateway(st); err != nil {
		return err
	}
	dir := regDir(r.Dirs, r.Profile)
	pendingPath := filepath.Join(dir, "pending.pem")
	pending, err := readKey(pendingPath)
	switch {
	case err == nil:
		// resume an interrupted rollover
	case errors.Is(err, os.ErrNotExist):
		interval := time.Duration(st.RolloverInterval) * time.Second
		if interval < MinRollover {
			interval = MinRollover
		}
		if !force && r.now().Sub(st.KeyCreatedAt) < interval {
			return nil
		}
		pending, err = jose.GenerateKey()
		if err != nil {
			return err
		}
		if err := writeKey(pendingPath, pending); err != nil {
			return err
		}
	default:
		return fmt.Errorf("read pending key: %w", err)
	}

	cur, err := readKey(filepath.Join(dir, "current.pem"))
	if err != nil {
		return fmt.Errorf("read host key: %w", err)
	}
	curPub, _ := jose.PublicJWK(&cur.PublicKey)
	curKid := curPub.Thumbprint()
	newPub, _ := jose.PublicJWK(&pending.PublicKey)
	newKid := newPub.Thumbprint()
	now := r.now()
	jti := jose.RandomID(16)
	aud := "acog:fdr:" + st.RuleID + ":rollover"
	base := map[string]any{"iss": "acog:fdr:" + st.RuleID, "sub": st.LineageID, "aud": aud,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": jti}
	ac := clone(base)
	ac["new_kid"] = newKid
	assertion, err := jose.Sign(cur, map[string]any{"typ": "acog-rollover+jwt", "kid": curKid}, ac)
	if err != nil {
		return err
	}
	pc := clone(base)
	pc["parent_kid"] = curKid
	proof, err := jose.Sign(pending, map[string]any{"typ": "acog-rollover+jwt", "kid": newKid}, pc)
	if err != nil {
		return err
	}
	_, err = r.Client.Rollover(ctx, gwclient.RolloverRequest{OrgID: st.OrgID, RuleID: st.RuleID, LineageID: st.LineageID,
		NewPublicJWK: newPub, Assertion: assertion, NewKeyProof: proof})
	if err != nil {
		if !gwclient.IsCode(err, "invalid_grant") {
			return err // transient: keep the pending key and re-send it next time
		}
		// Refused. If an earlier attempt was acknowledged by the server but the
		// answer was lost, the server's current key IS the pending key and the
		// refusal is about the re-send. Ask the server which key it accepts
		// before discarding anything: an exchange signed by the pending key.
		_, xerr := r.exchange(ctx, st, pending)
		switch {
		case xerr == nil:
			r.log("the gateway already holds the pending key; promoting it")
		case gwclient.IsCode(xerr, "invalid_grant"):
			// The server refuses the pending key too: it does not hold it.
			// Discard it so the next attempt starts clean; keep the current key.
			_ = os.Remove(pendingPath)
			return err
		default:
			// Could not find out (network, 429, 5xx). Keep the pending key: the
			// server may hold it, and a different next key from the same parent
			// would look like a clone and quarantine the lineage.
			return fmt.Errorf("%w (and could not confirm whether the gateway holds the pending key: %v)", err, xerr)
		}
	}
	// Acknowledged: promote. current.pem is replaced atomically; a crash
	// between the rename and the state write only causes one extra rollover.
	if err := os.Rename(pendingPath, filepath.Join(dir, "current.pem")); err != nil {
		return fmt.Errorf("promote pending key: %w", err)
	}
	if err := fsutil.SyncDir(dir); err != nil {
		return err
	}
	st.Kid = newKid
	st.KeyCreatedAt = now
	if err := saveRegState(r.Dirs, r.Profile, st); err != nil {
		return err
	}
	r.log("rolled the host key (new key " + newKid[:8] + "…)")
	return nil
}

func clone(m map[string]any) map[string]any {
	o := make(map[string]any, len(m)+1)
	for k, v := range m {
		o[k] = v
	}
	return o
}
