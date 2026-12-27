package tokens

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
)

const regRule = "fdr_reg1aaaaaaaaaaaaaaaaaa"

func (f *fixture) enroll(t *testing.T) *RegState {
	t.Helper()
	st, err := Enroll(context.Background(), f.dirs, "p", f.cl, f.gw.NewEnrollmentCode(regRule), f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (f *fixture) regFetcher(d config.Dirs) *RegisteredFetcher {
	return &RegisteredFetcher{Profile: "p", Dirs: d, Client: f.cl, Now: f.clk.Now, Log: f.log}
}

func TestEnrollAndExchange(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	if got := fakegw.Get(f.gw, func(s *fakegw.Server) string { return s.EnrollKeyStorage }); got != "file" {
		t.Fatalf("enrol acog_key_storage %q", got)
	}
	if st.RuleID != regRule || st.LineageID == "" || st.Audience != f.gw.Audience {
		t.Fatalf("state %+v", st)
	}
	fi, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "current.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("host key mode %v, want 0600", fi.Mode().Perm())
	}
	r := f.regFetcher(f.dirs)
	// strict replay is always on: two exchanges must use two distinct assertions
	for i := 0; i < 2; i++ {
		if _, err := r.Fetch(context.Background()); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
	}
}

func TestEnrollmentCodeSingleUseAndForged(t *testing.T) {
	f := newFixture(t)
	code := f.gw.NewEnrollmentCode(regRule)
	if _, err := Enroll(context.Background(), f.dirs, "p", f.cl, code, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	d2 := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	if _, err := Enroll(context.Background(), d2, "p", f.cl, code, f.clk.Now()); !gwclient.IsCode(err, "invalid_grant") {
		t.Fatalf("reused code: %v", err)
	}
	// forged: right shape, unknown to the server
	forged := strings.Replace(f.gw.NewEnrollmentCode(regRule), ".mac", ".zzz", 1)
	d3 := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	if _, err := Enroll(context.Background(), d3, "p", f.cl, forged, f.clk.Now()); !gwclient.IsCode(err, "invalid_grant") {
		t.Fatalf("forged code: %v", err)
	}
	for _, junk := range []string{"", "acog_fat_x", "acog_enr_", "acog_enr_!!!.x"} {
		if _, err := Enroll(context.Background(), d3, "p", f.cl, junk, f.clk.Now()); err == nil {
			t.Fatalf("junk code %q accepted", junk)
		}
	}
	if _, err := os.Stat(filepath.Join(d3.Config, "registered", "p", "current.pem")); err == nil {
		t.Fatal("a refused enrolment left a key on disk")
	}
}

func TestDailyRollover(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	r := f.regFetcher(f.dirs)
	f.clk.Add(23 * time.Hour)
	_, _ = r.Fetch(context.Background())
	if f.gw.LineageCurrentKid(st.LineageID) != st.Kid {
		t.Fatal("rolled before the interval")
	}
	f.clk.Add(2 * time.Hour)
	if _, err := r.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	st2, _ := LoadRegState(f.dirs, "p")
	if st2.Kid == st.Kid || f.gw.LineageCurrentKid(st.LineageID) != st2.Kid {
		t.Fatal("daily rollover did not promote the new key on both sides")
	}
	if _, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "pending.pem")); !os.IsNotExist(err) {
		t.Fatal("pending key left after promotion")
	}
	// old key past grace: the helper uses only the new one
	f.gw.ExpireLineageGrace()
	if _, err := r.Fetch(context.Background()); err != nil {
		t.Fatalf("exchange with the promoted key: %v", err)
	}
	if f.gw.LineageQuarantined(st.LineageID) {
		t.Fatal("lineage quarantined after a clean rollover")
	}
}

// Scenario 24: rollover with a lost response is idempotent.
func TestScenario24_RolloverLostResponseIdempotent(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	r := f.regFetcher(f.dirs)
	f.clk.Add(25 * time.Hour)
	f.gw.DropNextRollover()
	if err := r.Rollover(context.Background()); err == nil {
		t.Fatal("expected the dropped response to surface as an error")
	}
	pending := filepath.Join(f.dirs.Config, "registered", "p", "pending.pem")
	if _, err := os.Stat(pending); err != nil {
		t.Fatal("pending key not kept after a lost response")
	}
	serverKid := f.gw.LineageCurrentKid(st.LineageID)
	// Next run re-sends the same pending key; the server answers 200 again.
	f.gw.ExpireLineageGrace() // even after the grace period
	if _, err := r.Fetch(context.Background()); err != nil {
		t.Fatalf("exchange after resumed rollover: %v", err)
	}
	st2, _ := LoadRegState(f.dirs, "p")
	if st2.Kid != serverKid {
		t.Fatal("the resumed rollover promoted a different key than the server registered")
	}
	if f.gw.LineageQuarantined(st.LineageID) {
		t.Fatal("idempotent retry quarantined the lineage")
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	if out, err := exec.Command("cp", "-Rp", src, dst).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v %s", err, out)
	}
}

// Scenario 24 / 17f: a snapshot clone rolls first; the real host's next use is
// refused and the lineage stays quarantined. Two keys rolled from one parent
// also quarantine.
func TestScenario24_CloneQuarantinesOnlyThatLineage(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	// an unrelated host on the same rule
	other := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	ost, err := Enroll(context.Background(), other, "p", f.cl, f.gw.NewEnrollmentCode(regRule), f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	clone := config.Dirs{Config: t.TempDir() + "/c", State: t.TempDir()}
	copyDir(t, f.dirs.Config, clone.Config)

	f.clk.Add(25 * time.Hour)
	if err := f.regFetcher(clone).Rollover(context.Background()); err != nil {
		t.Fatalf("clone rollover: %v", err)
	}
	// The real host now rolls from the same parent with a different key.
	if err := f.regFetcher(f.dirs).Rollover(context.Background()); err == nil {
		t.Fatal("second key from one parent accepted")
	}
	if !f.gw.LineageQuarantined(st.LineageID) {
		t.Fatal("two keys from one parent did not quarantine the lineage")
	}
	if _, err := f.regFetcher(clone).Fetch(context.Background()); err == nil {
		t.Fatal("the clone still exchanges after quarantine")
	}
	if f.gw.LineageQuarantined(ost.LineageID) {
		t.Fatal("quarantine spread to another lineage")
	}
	if _, err := f.regFetcher(other).Fetch(context.Background()); err != nil {
		t.Fatalf("unrelated host refused: %v", err)
	}
}

func TestSupersededKeyAfterGraceQuarantines(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	clone := config.Dirs{Config: t.TempDir() + "/c", State: t.TempDir()}
	copyDir(t, f.dirs.Config, clone.Config)
	f.clk.Add(25 * time.Hour)
	if _, err := f.regFetcher(f.dirs).Fetch(context.Background()); err != nil { // real host rolls
		t.Fatal(err)
	}
	f.gw.ExpireLineageGrace()
	// the stale snapshot signs with the superseded key and does not roll
	// (its state says the key is new enough)
	cf := f.regFetcher(clone)
	stc, _ := LoadRegState(clone, "p")
	stc.KeyCreatedAt = f.clk.Now()
	_ = saveRegState(clone, "p", stc)
	if _, err := cf.Fetch(context.Background()); err == nil {
		t.Fatal("superseded key accepted after grace")
	}
	if !f.gw.LineageQuarantined(st.LineageID) {
		t.Fatal("superseded key after grace did not quarantine")
	}
}

func TestRegisteredRefusesLooseKeyPermissions(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	p := filepath.Join(f.dirs.Config, "registered", "p", "current.pem")
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.regFetcher(f.dirs).Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("world-readable key accepted: %v", err)
	}
}

func TestReEnrolRefusedWhileEnrolled(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	if _, err := Enroll(context.Background(), f.dirs, "p", f.cl, f.gw.NewEnrollmentCode(regRule), f.clk.Now()); err == nil {
		t.Fatal("second enrolment over an existing lineage accepted")
	}
}

func TestRuleFromCodeLayout(t *testing.T) {
	f := newFixture(t)
	code := f.gw.NewEnrollmentCode(regRule)
	got, err := ruleFromCode(code)
	if err != nil || got != regRule {
		t.Fatalf("%q %v", got, err)
	}
	payload := func(rule string, n int) string {
		b := []byte(strings.Repeat("c", 26) + rule + strings.Repeat("\x00", 8) + strings.Repeat("r", 16))
		return "acog_enr_" + jose.B64().EncodeToString(b[:n]) + ".mac"
	}
	for name, c := range map[string]string{
		"short payload": payload(regRule, 75),
		"no fdr prefix": payload("xyz_reg1aaaaaaaaaaaaaaaaaa", 76),
		"control bytes": payload("fdr_\x01eg1aaaaaaaaaaaaaaaaaa", 76),
		"no mac":        strings.TrimSuffix(code, code[strings.Index(code, "."):]) + ".",
		"wrong prefix":  strings.Replace(code, "acog_enr_", "acog_fat_", 1),
	} {
		if _, err := ruleFromCode(c); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
