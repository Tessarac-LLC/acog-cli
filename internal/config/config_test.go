// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNormalizeGatewayURL(t *testing.T) {
	ok := map[string]string{
		"https://acog.tessarac.com/gateway/": "https://acog.tessarac.com/gateway",
		"https://gateway.acog.tessarac.com":  "https://gateway.acog.tessarac.com",
		"http://127.0.0.1:8080":              "http://127.0.0.1:8080",
		"http://localhost:1/gw":              "http://localhost:1/gw",
	}
	for in, want := range ok {
		got, err := NormalizeGatewayURL(in)
		if err != nil || got != want {
			t.Fatalf("%s -> %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"http://acog.tessarac.com/gateway", "ftp://x", "https://u:p@x", "https://x/?a=1",
		"https://x/#f", "https:///nohost", "https://x/../y", "acog.tessarac.com"} {
		if _, err := NormalizeGatewayURL(bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestResolveEnvOverridesAndDefaults(t *testing.T) {
	f := &File{Profiles: map[string]Profile{"a": {GatewayURL: "https://g.example/gateway", OrgID: "org_1"}}, DefaultProfile: "a"}
	t.Setenv("ACOG_PROFILE", "")
	name, p, err := Resolve(f, "", Overrides{})
	if err != nil || name != "a" || p.OrgID != "org_1" {
		t.Fatalf("%s %+v %v", name, p, err)
	}
	if p.DefaultAudience() != "https://g.example/gateway/o/org_1" {
		t.Fatalf("audience %q", p.DefaultAudience())
	}
	t.Setenv("ACOG_FEDERATION_RULE_ID", "fdr_env")
	t.Setenv("ACOG_GATEWAY_URL", "https://other.example/")
	_, p, _ = Resolve(f, "", Overrides{})
	if p.RuleID != "fdr_env" || p.GatewayURL != "https://other.example" {
		t.Fatalf("env overrides: %+v", p)
	}
	t.Setenv("ACOG_GATEWAY_URL", "")
	_, p, _ = Resolve(&File{Profiles: map[string]Profile{}}, "new", Overrides{})
	if p.GatewayURL != DefaultGatewayURL {
		t.Fatal("default gateway")
	}
	for _, bad := range []string{"../x", "a/b", ".hidden", "Dev"} {
		if _, _, err := Resolve(f, bad, Overrides{}); err == nil {
			t.Fatalf("profile %q accepted", bad)
		}
	}
}

func TestSaveIsOwnerOnly(t *testing.T) {
	d := Dirs{Config: filepath.Join(t.TempDir(), "cfg")}
	if err := Save(d, &File{Profiles: map[string]Profile{"x": {GatewayURL: "https://g"}}}); err != nil {
		t.Fatal(err)
	}
	f, err := Load(d)
	if err != nil || f.Profiles["x"].GatewayURL != "https://g" {
		t.Fatalf("%v %+v", err, f)
	}
	if runtime.GOOS == "windows" {
		return
	}
	fi, _ := os.Stat(filepath.Join(d.Config, "config.json"))
	di, _ := os.Stat(d.Config)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes file %v dir %v", fi.Mode().Perm(), di.Mode().Perm())
	}
}

func TestOverridePrecedence(t *testing.T) {
	for _, k := range []string{"ACOG_PROFILE", "ACOG_GATEWAY_URL", "ACOG_ORGANIZATION_ID", "ACOG_FEDERATION_RULE_ID",
		"ANTHROPIC_BASE_URL", "ANTHROPIC_ORGANIZATION_ID", "ANTHROPIC_FEDERATION_RULE_ID"} {
		t.Setenv(k, "")
	}
	empty := &File{Profiles: map[string]Profile{}}
	prof := &File{Profiles: map[string]Profile{"default": {GatewayURL: "https://profile.example/gateway", OrgID: "org_p", RuleID: "fdr_p"}}}

	// lowest: ANTHROPIC_* only
	t.Setenv("ANTHROPIC_BASE_URL", "https://gateway.acog.example/anthropic/")
	t.Setenv("ANTHROPIC_ORGANIZATION_ID", "org_a")
	t.Setenv("ANTHROPIC_FEDERATION_RULE_ID", "fdr_a")
	_, p, err := Resolve(empty, "", Overrides{})
	if err != nil || p.GatewayURL != "https://gateway.acog.example" || p.OrgID != "org_a" || p.RuleID != "fdr_a" {
		t.Fatalf("ANTHROPIC_* fallback: %+v %v", p, err)
	}
	// profile beats ANTHROPIC_*
	_, p, _ = Resolve(prof, "", Overrides{})
	if p.GatewayURL != "https://profile.example/gateway" || p.OrgID != "org_p" || p.RuleID != "fdr_p" {
		t.Fatalf("profile: %+v", p)
	}
	// ACOG_* beats profile
	t.Setenv("ACOG_GATEWAY_URL", "https://acogenv.example/gateway")
	t.Setenv("ACOG_ORGANIZATION_ID", "org_e")
	t.Setenv("ACOG_FEDERATION_RULE_ID", "fdr_e")
	_, p, _ = Resolve(prof, "", Overrides{})
	if p.GatewayURL != "https://acogenv.example/gateway" || p.OrgID != "org_e" || p.RuleID != "fdr_e" {
		t.Fatalf("ACOG env: %+v", p)
	}
	// flags beat everything
	_, p, _ = Resolve(prof, "", Overrides{GatewayURL: "https://flag.example/gateway", OrgID: "org_f", RuleID: "fdr_f"})
	if p.GatewayURL != "https://flag.example/gateway" || p.OrgID != "org_f" || p.RuleID != "fdr_f" {
		t.Fatalf("flags: %+v", p)
	}
}

func TestAnthropicBaseURLNeverAnthropicAPI(t *testing.T) {
	for _, k := range []string{"ACOG_PROFILE", "ACOG_GATEWAY_URL"} {
		t.Setenv(k, "")
	}
	for _, v := range []string{"https://api.anthropic.com", "https://API.Anthropic.com/v1", "https://anthropic.com"} {
		t.Setenv("ANTHROPIC_BASE_URL", v)
		_, p, _ := Resolve(&File{Profiles: map[string]Profile{}}, "", Overrides{})
		if p.GatewayURL != DefaultGatewayURL {
			t.Fatalf("%s became the gateway: %s", v, p.GatewayURL)
		}
	}
}

func TestProfileNamesSafeEverywhere(t *testing.T) {
	for _, ok := range []string{"default", "ci", "dev.east", "fdr_abc", "a-b", "nulls", "console"} {
		if !ValidProfileName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"Dev", "dev.", "nul", "con", "nul.txt", "com1", "lpt9.x", "", "-x", ".x"} {
		if ValidProfileName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	t.Setenv("ACOG_PROFILE", "")
	_, err := ProfileName(&File{DefaultProfile: "Dev"}, "")
	if err == nil || !strings.Contains(err.Error(), "default_profile in config.json") {
		t.Fatalf("error does not say where the name came from: %v", err)
	}
	t.Setenv("ACOG_PROFILE", "Ci")
	if _, err := ProfileName(&File{}, ""); err == nil || !strings.Contains(err.Error(), "ACOG_PROFILE") {
		t.Fatalf("env source not named: %v", err)
	}
}
