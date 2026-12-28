// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package tokens

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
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
		t.Fatalf("enrol key_storage %q", got)
	}
	if st.RuleID != regRule || st.LineageID == "" || st.Audience != f.gw.Audience {
		t.Fatalf("state %+v", st)
	}
	fi, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "current.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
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
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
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

// Red-team finding 12: the server applied a rollover whose answer was lost,
// then refuses the re-send. The helper must not delete the pending key (the
// only key the server now accepts): it checks with an exchange and promotes.
func TestResumedRolloverRefusedButServerHoldsPendingKey(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	r := f.regFetcher(f.dirs)
	f.clk.Add(25 * time.Hour)
	f.gw.DropNextRollover()
	_ = r.Rollover(context.Background())
	f.gw.Set(func(s *fakegw.Server) { s.RefuseRolloverResend = true })
	f.gw.ExpireLineageGrace()
	if _, err := r.Fetch(context.Background()); err != nil {
		t.Fatalf("exchange after a refused re-send: %v", err)
	}
	st2, _ := LoadRegState(f.dirs, "p")
	if st2.Kid != f.gw.LineageCurrentKid(st.LineageID) {
		t.Fatal("the helper did not promote the key the server holds")
	}
	if _, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "pending.pem")); !os.IsNotExist(err) {
		t.Fatal("pending key left behind")
	}
}

// A rollover the server refuses for good discards the pending key and keeps
// the current one working.
func TestRefusedRolloverDiscardsPendingKeepsCurrent(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	r := f.regFetcher(f.dirs)
	f.gw.Set(func(s *fakegw.Server) { s.RefuseRollovers = true })
	if err := r.Rollover(context.Background()); !gwclient.IsCode(err, "invalid_grant") {
		t.Fatalf("want the refusal, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "pending.pem")); !os.IsNotExist(err) {
		t.Fatal("refused pending key kept")
	}
	if _, err := r.Fetch(context.Background()); err != nil {
		t.Fatalf("current key no longer works: %v", err)
	}
	if st2, _ := LoadRegState(f.dirs, "p"); st2.Kid != st.Kid {
		t.Fatal("state changed after a refused rollover")
	}
}

func TestEnrolChecksKidAndMinimumInterval(t *testing.T) {
	f := newFixture(t)
	f.gw.Set(func(s *fakegw.Server) { s.EnrollKid = "someone-elses-kid" })
	if _, err := Enroll(context.Background(), f.dirs, "p", f.cl, f.gw.NewEnrollmentCode(regRule), f.clk.Now()); err == nil {
		t.Fatal("enrolment answer for a different key accepted")
	}
	if _, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "state.json")); err == nil {
		t.Fatal("state written for a mismatched enrolment")
	}
	f.gw.Set(func(s *fakegw.Server) { s.EnrollKid = ""; s.EnrollInterval = 60 })
	st := f.enroll(t)
	if st.RolloverInterval != 3600 {
		t.Fatalf("interval %d, want the 1 h minimum", st.RolloverInterval)
	}
	r := f.regFetcher(f.dirs)
	f.clk.Add(59 * time.Minute)
	_, _ = r.Fetch(context.Background())
	if s2, _ := LoadRegState(f.dirs, "p"); s2.Kid != st.Kid {
		t.Fatal("rolled before the 1 h minimum")
	}
	f.clk.Add(2 * time.Minute)
	_, _ = r.Fetch(context.Background())
	if s2, _ := LoadRegState(f.dirs, "p"); s2.Kid == st.Kid {
		t.Fatal("did not roll after the 1 h minimum")
	}
}

func TestRegisteredKeyOnlySignsForItsGateway(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	var hits atomic.Int32
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(503) }))
	defer spy.Close()
	r := &RegisteredFetcher{Profile: "p", Dirs: f.dirs, Client: gwclient.New(spy.URL, "t"), Now: f.clk.Now}
	if _, err := r.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "enrolled with") {
		t.Fatalf("exchange: host key used for another gateway: %v", err)
	}
	if err := r.Rollover(context.Background()); err == nil || !strings.Contains(err.Error(), "enrolled with") {
		t.Fatalf("rollover: host key used for another gateway: %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the other gateway received %d requests", n)
	}
	if _, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "pending.pem")); err == nil {
		t.Fatal("a pending key was generated for the wrong gateway")
	}
}

// Round-2 F3: if the confirming exchange fails transiently, the pending key is
// kept (the server may hold it); discarding it would make the next rollover a
// second child of the same parent and quarantine the lineage.
func TestTransientConfirmKeepsPendingKey(t *testing.T) {
	f := newFixture(t)
	st := f.enroll(t)
	r := f.regFetcher(f.dirs)
	f.clk.Add(25 * time.Hour)
	f.gw.DropNextRollover()
	_ = r.Rollover(context.Background())
	f.gw.Set(func(s *fakegw.Server) { s.RefuseRolloverResend = true; s.FailExchanges = 503 })
	if err := r.Rollover(context.Background()); err == nil {
		t.Fatal("expected the refusal to surface")
	}
	pending := filepath.Join(f.dirs.Config, "registered", "p", "pending.pem")
	if _, err := os.Stat(pending); err != nil {
		t.Fatal("pending key discarded after a transient confirmation failure")
	}
	f.gw.Set(func(s *fakegw.Server) { s.FailExchanges = 0 })
	if _, err := r.Fetch(context.Background()); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if s2, _ := LoadRegState(f.dirs, "p"); s2.Kid != f.gw.LineageCurrentKid(st.LineageID) || f.gw.LineageQuarantined(st.LineageID) {
		t.Fatal("did not converge on the server's key")
	}
}

// Round-4 finding 12 (N3, N4): the enrol answer must name the code's rule and
// an https audience.
func TestEnrolRefusesWrongRuleOrAudience(t *testing.T) {
	for name, set := range map[string]func(*fakegw.Server){
		"other rule":    func(s *fakegw.Server) { s.EnrollRule = "fdr_otheraaaaaaaaaaaaaaaaa" },
		"http audience": func(s *fakegw.Server) { s.EnrollAudience = "http://acog.example/gateway/o/org_test" },
		"no host":       func(s *fakegw.Server) { s.EnrollAudience = "https:///gateway" },
		"control chars": func(s *fakegw.Server) { s.EnrollAudience = "https://acog.example/\x1b[2J" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.gw.Set(set)
			if _, err := Enroll(context.Background(), f.dirs, "p", f.cl, f.gw.NewEnrollmentCode(regRule), f.clk.Now()); err == nil {
				t.Fatal("accepted")
			}
			if _, err := os.Stat(filepath.Join(f.dirs.Config, "registered", "p", "state.json")); err == nil {
				t.Fatal("state written for a refused enrolment")
			}
		})
	}
}
