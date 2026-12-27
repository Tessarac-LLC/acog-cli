// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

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

// Profile names are lower case: on case-insensitive file systems (macOS,
// Windows) "Dev" and "dev" would share their on-disk state.
var profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// windowsReserved are device names Windows treats specially as a file or
// directory name, with or without an extension.
var windowsReserved = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true}

// ValidProfileName reports whether a name is safe to use in file names and
// keychain item names on every platform.
func ValidProfileName(n string) bool {
	if !profileName.MatchString(n) || strings.HasSuffix(n, ".") {
		return false
	}
	base, _, _ := strings.Cut(n, ".")
	return !windowsReserved[base]
}

// ProfileNameRule describes valid names for error messages.
const ProfileNameRule = "lower-case letters, digits, '.', '_' and '-'; not ending in '.'; not a Windows device name such as nul or con"

// ProfileName picks the profile name: the flag, then ACOG_PROFILE, then the
// configured default, then "default". It says where an invalid name came from.
func ProfileName(f *File, flag string) (string, error) {
	name, from := flag, "--profile"
	if name == "" {
		name, from = os.Getenv("ACOG_PROFILE"), "ACOG_PROFILE"
	}
	if name == "" {
		name, from = f.DefaultProfile, "default_profile in config.json"
	}
	if name == "" {
		name = "default"
	}
	if !ValidProfileName(name) {
		return "", fmt.Errorf("invalid profile name %q (from %s): use %s", name, from, ProfileNameRule)
	}
	return name, nil
}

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

// Overrides are per-command flags (--gateway, --org, --rule).
type Overrides struct {
	GatewayURL string
	OrgID      string
	RuleID     string
}

// Resolve picks the profile name (flag, then ACOG_PROFILE, then the default,
// then "default") and applies, highest first (with the
// profile file slotted in as explicit configuration):
//
//	gateway: --gateway, ACOG_GATEWAY_URL, profile, ANTHROPIC_BASE_URL, the SaaS default
//	org:     --org,     ACOG_ORGANIZATION_ID, profile, ANTHROPIC_ORGANIZATION_ID
//	rule:    --rule,    ACOG_FEDERATION_RULE_ID, profile, ANTHROPIC_FEDERATION_RULE_ID
//
// ANTHROPIC_BASE_URL is used only when it is not Anthropic's own API (a token
// or platform assertion must never be sent there), and a trailing /anthropic
// (the gateway's native passthrough prefix) is removed.
func Resolve(f *File, flagName string, o Overrides) (string, Profile, error) {
	name, err := ProfileName(f, flagName)
	if err != nil {
		return "", Profile{}, err
	}
	p := f.Profiles[name]
	pick := func(flag, env, profile, fallbackEnv string) string {
		for _, v := range []string{flag, os.Getenv(env), profile} {
			if v != "" {
				return v
			}
		}
		if fallbackEnv != "" {
			return os.Getenv(fallbackEnv)
		}
		return ""
	}
	p.OrgID = pick(o.OrgID, "ACOG_ORGANIZATION_ID", p.OrgID, "ANTHROPIC_ORGANIZATION_ID")
	p.RuleID = pick(o.RuleID, "ACOG_FEDERATION_RULE_ID", p.RuleID, "ANTHROPIC_FEDERATION_RULE_ID")
	p.GatewayURL = pick(o.GatewayURL, "ACOG_GATEWAY_URL", p.GatewayURL, "")
	if p.GatewayURL == "" {
		if v := anthropicBase(os.Getenv("ANTHROPIC_BASE_URL")); v != "" {
			p.GatewayURL = v
		}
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

// anthropicBase turns ANTHROPIC_BASE_URL into a gateway base, or "" when it is
// unset, unparsable, or Anthropic's own API.
func anthropicBase(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if h == "anthropic.com" || strings.HasSuffix(h, ".anthropic.com") {
		return ""
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/anthropic")
	return u.String()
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
// https://<gateway host>/gateway/o/<org_id>. Rules on the dedicated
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
