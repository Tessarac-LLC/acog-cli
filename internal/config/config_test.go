package config

import (
	"os"
	"path/filepath"
	"runtime"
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
	name, p, err := Resolve(f, "")
	if err != nil || name != "a" || p.OrgID != "org_1" {
		t.Fatalf("%s %+v %v", name, p, err)
	}
	if p.DefaultAudience() != "https://g.example/gateway/o/org_1" {
		t.Fatalf("audience %q", p.DefaultAudience())
	}
	t.Setenv("ACOG_FEDERATION_RULE_ID", "fdr_env")
	t.Setenv("ACOG_GATEWAY_URL", "https://other.example/")
	_, p, _ = Resolve(f, "")
	if p.RuleID != "fdr_env" || p.GatewayURL != "https://other.example" {
		t.Fatalf("env overrides: %+v", p)
	}
	t.Setenv("ACOG_GATEWAY_URL", "")
	_, p, _ = Resolve(&File{Profiles: map[string]Profile{}}, "new")
	if p.GatewayURL != DefaultGatewayURL {
		t.Fatal("default gateway")
	}
	for _, bad := range []string{"../x", "a/b", ".hidden"} {
		if _, _, err := Resolve(f, bad); err == nil {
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
