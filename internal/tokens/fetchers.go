package tokens

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"time"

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
//   - The refresh and the store of the rotated token run on a context
//     detached from the caller's, so a caller's deadline cannot cut a rotation
//     off between the server rotating and the helper storing.
//   - The rotated refresh token is stored before anything else; if storing it
//     fails after retries, it is kept in memory for this process (and used by
//     its next refresh), and the caller is told the sign-in will end.
type SigninFetcher struct {
	Profile string
	Store   secrets.Store
	Client  *gwclient.Client
	Log     func(string)

	dpop     *gwclient.DPoP
	unstored string // rotated refresh token that could not be stored
}

func (s *SigninFetcher) ID() string { return "signin" }

func (s *SigninFetcher) log(m string) {
	if s.Log != nil {
		s.Log(m)
	}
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
		b, err := s.Store.Get(RefreshItem(s.Profile))
		if errors.Is(err, secrets.ErrNotFound) {
			return nil, ErrNotSignedIn
		}
		if err != nil {
			return nil, fmt.Errorf("read refresh token from %s: %w", s.Store.Location(), err)
		}
		rt = string(b)
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	t, err := s.Client.Refresh(rctx, s.dpop, rt)
	if t != nil && t.RefreshToken != "" {
		if serr := s.store(t.RefreshToken); serr != nil {
			s.unstored = t.RefreshToken
			s.log("could not store the rotated refresh token in " + s.Store.Location() + " (" + serr.Error() +
				"); this process keeps working, but the sign-in ends when it exits: fix the keychain and run `acog login`")
		} else {
			s.unstored = ""
		}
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
