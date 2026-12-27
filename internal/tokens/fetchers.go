package tokens

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"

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

// SigninFetcher refreshes the developer sign-in grant (spec §4.5). The rotated
// refresh token is stored before the access token is returned. A lost refresh
// response is retried with the same refresh token: the server re-issues a
// successor when it is re-presented within 60 s with the same device key.
type SigninFetcher struct {
	Profile string
	Store   secrets.Store
	Client  *gwclient.Client
	Log     func(string)
	dpop    *gwclient.DPoP
}

func (s *SigninFetcher) ID() string { return "signin" }

func (s *SigninFetcher) Fetch(ctx context.Context) (*gwclient.TokenResponse, error) {
	if s.dpop == nil {
		k, err := LoadDeviceKey(s.Store, s.Profile)
		if err != nil {
			return nil, err
		}
		s.dpop = gwclient.NewDPoP(k)
	}
	rt, err := s.Store.Get(RefreshItem(s.Profile))
	if errors.Is(err, secrets.ErrNotFound) {
		return nil, ErrNotSignedIn
	}
	if err != nil {
		return nil, fmt.Errorf("read refresh token from %s: %w", s.Store.Location(), err)
	}
	t, err := s.Client.Refresh(ctx, s.dpop, string(rt))
	if gwclient.IsCode(err, "invalid_grant") {
		return nil, fmt.Errorf("%w: your sign-in has ended; run `acog login`", err)
	}
	if err != nil {
		return nil, err
	}
	if err := s.Store.Set(RefreshItem(s.Profile), []byte(t.RefreshToken)); err != nil {
		// The access token is good; the next refresh within 60 s can still
		// re-present the old refresh token (lost-response rule).
		if s.Log != nil {
			s.Log("could not store the rotated refresh token (" + err.Error() + "); run `acog login` if the next refresh fails")
		}
	}
	return t, nil
}
