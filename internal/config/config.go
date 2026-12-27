// Package config holds the helper's profiles and the directories it writes to.
//
// A profile names one gateway and, for federated sources, the organization and
// federation rule to exchange against. Profiles live in
// <UserConfigDir>/acog/config.json (0600, directory 0700). Environment variables
// override any field, so CI jobs need no file at all.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Tessarac-LLC/acog-cli/internal/fsutil"
)

// DefaultGatewayURL is the SaaS gateway on the console host.
const DefaultGatewayURL = "https://acog.tessarac.com/gateway"

// Profile is one named configuration.
type Profile struct {
	// GatewayURL is the gateway base: https://<console>/gateway or https://gateway.acog…
	GatewayURL string `json:"gateway_url"`
	// OrgID and RuleID identify the federation rule for federated sources.
	OrgID  string `json:"organization_id,omitempty"`
	RuleID string `json:"federation_rule_id,omitempty"`
	// Audience is the rule audience requested from platform token sources
	// (GitHub, GCP, Azure, AWS). Default: <gateway origin>/gateway/o/<org>.
	Audience string `json:"audience,omitempty"`
	// Source is the default --source for `acog token`.
	Source string `json:"source,omitempty"`
}

// File is the on-disk configuration.
type File struct {
	DefaultProfile string             `json:"default_profile,omitempty"`
	Profiles       map[string]Profile `json:"profiles"`
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// ValidProfileName reports whether a name is safe to use in file names and
// keychain item names.
func ValidProfileName(n string) bool { return profileName.MatchString(n) }

// Dirs are the directories the helper uses. Tests point them at a temp dir.
type Dirs struct {
	Config string // config.json, registered keys
	State  string // token cache, locks
}

// DefaultDirs resolves the per-user directories. ACOG_CONFIG_DIR and
// ACOG_STATE_DIR override them (containers, tests).
func DefaultDirs() (Dirs, error) {
	cfg := os.Getenv("ACOG_CONFIG_DIR")
	if cfg == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return Dirs{}, fmt.Errorf("no user config directory: %w (set ACOG_CONFIG_DIR)", err)
		}
		cfg = filepath.Join(base, "acog")
	}
	state := os.Getenv("ACOG_STATE_DIR")
	if state == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return Dirs{}, fmt.Errorf("no user cache directory: %w (set ACOG_STATE_DIR)", err)
		}
		state = filepath.Join(base, "acog")
	}
	return Dirs{Config: cfg, State: state}, nil
}

func (d Dirs) path() string { return filepath.Join(d.Config, "config.json") }

// Load reads the config file; a missing file is an empty config.
func Load(d Dirs) (*File, error) {
	f := &File{Profiles: map[string]Profile{}}
	b, err := os.ReadFile(d.path())
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, f); err != nil {
		return nil, fmt.Errorf("%s: %w", d.path(), err)
	}
	if f.Profiles == nil {
		f.Profiles = map[string]Profile{}
	}
	return f, nil
}

// Save writes the config atomically with 0600 permissions.
func Save(d Dirs, f *File) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(d.path(), append(b, '\n'), 0o600)
}

// Resolve picks the profile name (flag, then ACOG_PROFILE, then the default,
// then "default") and applies environment overrides.
func Resolve(f *File, name string) (string, Profile, error) {
	if name == "" {
		name = os.Getenv("ACOG_PROFILE")
	}
	if name == "" {
		name = f.DefaultProfile
	}
	if name == "" {
		name = "default"
	}
	if !ValidProfileName(name) {
		return "", Profile{}, fmt.Errorf("invalid profile name %q", name)
	}
	p := f.Profiles[name]
	if v := os.Getenv("ACOG_GATEWAY_URL"); v != "" {
		p.GatewayURL = v
	}
	if v := os.Getenv("ACOG_ORGANIZATION_ID"); v != "" {
		p.OrgID = v
	}
	if v := os.Getenv("ACOG_FEDERATION_RULE_ID"); v != "" {
		p.RuleID = v
	}
	if v := os.Getenv("ACOG_AUDIENCE"); v != "" {
		p.Audience = v
	}
	if v := os.Getenv("ACOG_SOURCE"); v != "" {
		p.Source = v
	}
	if p.GatewayURL == "" {
		p.GatewayURL = DefaultGatewayURL
	}
	gw, err := NormalizeGatewayURL(p.GatewayURL)
	if err != nil {
		return "", Profile{}, err
	}
	p.GatewayURL = gw
	return name, p, nil
}

// NormalizeGatewayURL requires https (http only for loopback hosts, used by
// local test servers), no query, no fragment, no user info, and strips a
// trailing slash.
func NormalizeGatewayURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("gateway URL: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" || u.Opaque != "" {
		return "", fmt.Errorf("gateway URL %q must be a plain https://host[/path] URL", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("gateway URL %q must use https", raw)
		}
	default:
		return "", fmt.Errorf("gateway URL %q must use https", raw)
	}
	if strings.Contains(u.Path, "..") {
		return "", fmt.Errorf("gateway URL %q must not contain '..'", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// IsLoopbackHost reports whether h names the loopback interface.
func IsLoopbackHost(h string) bool {
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// DefaultAudience is the ACOG-minted rule audience for an org:
// https://<gateway host>/gateway/o/<org_id> (spec §4.1). Rules on the dedicated
// gateway host use the console host's audience, so it must be configured there.
func (p Profile) DefaultAudience() string {
	if p.Audience != "" {
		return p.Audience
	}
	u, err := url.Parse(p.GatewayURL)
	if err != nil || p.OrgID == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/gateway/o/" + p.OrgID
}
