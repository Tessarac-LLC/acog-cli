package tokens

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/fsutil"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/sources"
)

// AssertionFetcher exchanges a platform assertion (spec §4.2 grant 1).
type AssertionFetcher struct {
	Source   sources.Source
	Audience string
	RuleID   string
	OrgID    string
	Client   *gwclient.Client
}

func (a *AssertionFetcher) ID() string { return a.Source.Name() + "|" + a.RuleID + "|" + a.OrgID }

func (a *AssertionFetcher) Fetch(ctx context.Context) (*gwclient.TokenResponse, error) {
	as, err := a.Source.Assertion(ctx, a.Audience)
	if err != nil {
		return nil, err
	}
	t, err := a.Client.ExchangeJWT(ctx, as, a.RuleID, a.OrgID)
	if gwclient.IsCode(err, "invalid_grant") {
		return nil, fmt.Errorf("%w (the gateway refused the %s token for rule %s: check the rule's issuer, audience and pins)", err, a.Source.Name(), a.RuleID)
	}
	return t, err
}

// Secret item names for a profile.
func RefreshItem(profile string) string   { return profile + ".refresh-token" }
func DeviceKeyItem(profile string) string { return profile + ".device-key" }
func ProxyKeyItem(profile string) string  { return profile + ".proxy-key" }

// GatewayItem records which gateway the profile's sign-in belongs to. The
// refresh token and device key are only ever sent to that gateway.
func GatewayItem(profile string) string { return profile + ".signin-gateway" }

// ErrNotSignedIn means `acog login` has not been run for the profile.
var ErrNotSignedIn = errors.New("not signed in: run `acog login`")

// LoadDeviceKey reads the profile's DPoP device key.
func LoadDeviceKey(st secrets.Store, profile string) (*ecdsa.PrivateKey, error) {
	b, err := st.Get(DeviceKeyItem(profile))
	if errors.Is(err, secrets.ErrNotFound) {
		return nil, ErrNotSignedIn
	}
	if err != nil {
		return nil, fmt.Errorf("read device key from %s: %w", st.Location(), err)
	}
	return jose.ParsePrivateKey(b)
}

// CheckSigninGateway refuses to use a profile's sign-in against a gateway
// other than the one it was issued by.
func CheckSigninGateway(st secrets.Store, profile, gateway string) error {
	b, err := st.Get(GatewayItem(profile))
	if errors.Is(err, secrets.ErrNotFound) {
		return ErrNotSignedIn
	}
	if err != nil {
		return fmt.Errorf("read sign-in gateway from %s: %w", st.Location(), err)
	}
	if string(b) != gateway {
		return fmt.Errorf("profile %q is signed in to %s, not %s; run `acog login --gateway %s` (or use another --profile) to sign in there",
			profile, string(b), gateway, gateway)
	}
	return nil
}

// SigninFetcher refreshes the developer sign-in grant (spec §4.5).
//
//   - It runs under the profile lock (Manager), so one process refreshes at a
//     time, and `acog login` / `logout` take the same lock.
//   - The device key is re-read on every refresh, so a long-running process
//     (acog proxy) follows a new sign-in without restarting.
//   - A refresh is started only with enough of the caller's deadline left to
//     finish it and store the result, and it runs on a context detached from
//     the caller's, so the caller's deadline cannot cut it off between the
//     server rotating the token and the helper storing it.
//   - The rotated refresh token is stored before anything else. If the
//     secret store refuses it (after retries), it goes to an owner-only
//     fallback file under the state directory, keyed to the device key, which
//     every acog process reads first; only if that fails too is the sign-in
//     reported as ending.
type SigninFetcher struct {
	Profile string
	Store   secrets.Store
	Client  *gwclient.Client
	Log     func(string)
	// FallbackDir holds rotated refresh tokens the secret store refused.
	FallbackDir string

	dpop     *gwclient.DPoP
	unstored string // rotated refresh token that could be stored nowhere
}

// MinRefreshTime is the least deadline left for which a refresh is started.
var MinRefreshTime = 2 * time.Second

func (s *SigninFetcher) ID() string { return "signin" }

func (s *SigninFetcher) log(m string) {
	if s.Log != nil {
		s.Log(m)
	}
}

func (s *SigninFetcher) fallbackPath() string {
	if s.FallbackDir == "" || s.dpop == nil {
		return ""
	}
	return filepath.Join(s.FallbackDir, s.Profile+"-"+s.dpop.Thumbprint()+".refresh-token")
}

func (s *SigninFetcher) readFallback() string {
	p := s.fallbackPath()
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil || fsutil.CheckPrivateFile(p) != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *SigninFetcher) Fetch(ctx context.Context) (*gwclient.TokenResponse, error) {
	if err := CheckSigninGateway(s.Store, s.Profile, s.Client.Base); err != nil {
		return nil, err
	}
	k, err := LoadDeviceKey(s.Store, s.Profile)
	if err != nil {
		return nil, err
	}
	if s.dpop == nil || !s.dpop.Key.Equal(k) {
		s.dpop = gwclient.NewDPoP(k)
		s.unstored = "" // a new sign-in replaced the grant
	}
	rt := s.unstored
	if rt == "" {
		rt = s.readFallback()
	}
	if rt == "" {
		b, err := s.Store.Get(RefreshItem(s.Profile))
		if errors.Is(err, secrets.ErrNotFound) {
			return nil, ErrNotSignedIn
		}
		if err != nil {
			return nil, fmt.Errorf("read refresh token from %s: %w", s.Store.Location(), err)
		}
		rt = string(b)
	}
	budget := 12 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		left := time.Until(dl) - time.Second // leave time to store and answer
		if left < MinRefreshTime {
			return nil, errors.New("not enough time left to refresh the sign-in safely; retry")
		}
		budget = min(budget, left)
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	t, err := s.Client.Refresh(rctx, s.dpop, rt)
	if t != nil && t.RefreshToken != "" {
		s.keep(t.RefreshToken)
	}
	switch {
	case gwclient.IsCode(err, "invalid_grant"):
		return nil, fmt.Errorf("%w: your sign-in has ended; run `acog login`", err)
	case gwclient.IsCode(err, "invalid_dpop_proof"):
		return nil, fmt.Errorf("%w: the gateway refused this device's proof; check that the system clock is correct, then run `acog login` if it persists", err)
	case err != nil:
		return nil, err
	}
	return t, nil
}

// keep persists a rotated refresh token: the secret store, else the fallback
// file, else this process's memory.
func (s *SigninFetcher) keep(rt string) {
	fb := s.fallbackPath()
	serr := s.store(rt)
	if serr == nil {
		s.unstored = ""
		if fb != "" {
			_ = os.Remove(fb)
		}
		return
	}
	if fb != "" {
		if err := fsutil.WriteFileAtomic(fb, []byte(rt), 0o600); err == nil {
			s.unstored = ""
			s.log("could not store the rotated refresh token in " + s.Store.Location() + " (" + serr.Error() +
				"); kept it in the owner-only file " + fb + " until the keychain works again")
			return
		}
	}
	s.unstored = rt
	s.log("could not store the rotated refresh token anywhere (" + serr.Error() +
		"); your sign-in will end at the next refresh by any other acog process: fix the keychain and run `acog login`")
}

func (s *SigninFetcher) store(rt string) error {
	var err error
	for i := 0; i < 3; i++ {
		if err = s.Store.Set(RefreshItem(s.Profile), []byte(rt)); err == nil {
			return nil
		}
		time.Sleep(time.Duration(100*(i+1)) * time.Millisecond)
	}
	return err
}
