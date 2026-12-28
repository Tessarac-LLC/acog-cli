// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/lock"
	"github.com/Tessarac-LLC/acog-cli/internal/sources"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

type harness struct {
	gw      *fakegw.Server
	dirs    config.Dirs
	execed  []string
	execEnv []string
}

func newHarness(t *testing.T) *harness {
	gw := fakegw.New()
	t.Cleanup(gw.Close)
	d := t.TempDir()
	t.Setenv("ACOG_SECRET_STORE", "file") // never touch the developer's real keychain in tests
	for _, k := range []string{"ACOG_PROFILE", "ACOG_GATEWAY_URL", "ACOG_ORGANIZATION_ID", "ACOG_FEDERATION_RULE_ID", "ACOG_AUDIENCE", "ACOG_SOURCE", "ACOG_ENROLLMENT_CODE",
		"ANTHROPIC_BASE_URL", "ANTHROPIC_ORGANIZATION_ID", "ANTHROPIC_FEDERATION_RULE_ID"} {
		t.Setenv(k, "")
	}
	gw.AddAccount(testEmail, &fakegw.Account{Memberships: []fakegw.Membership{{OrgID: gw.OrgID, OrgName: "Test", CanUse: true}}})
	return &harness{gw: gw, dirs: config.Dirs{Config: d + "/cfg", State: d + "/state"}}
}

func (h *harness) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	return h.runIn(t, strings.NewReader(stdin), args...)
}

// lazyLines answers one prompt per read, computing each answer when it is
// read (so a test can type the code that was just emailed).
type lazyLines []func() string

func (l *lazyLines) Read(p []byte) (int, error) {
	if len(*l) == 0 {
		return 0, io.EOF
	}
	line := (*l)[0]() + "\n"
	*l = (*l)[1:]
	return copy(p, line), nil
}

const testEmail = "dev@example.com"

// login signs in by email code, typing the code the fake gateway emailed.
func (h *harness) login(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	in := lazyLines{func() string { return h.gw.Mailbox(testEmail) }}
	return h.runIn(t, &in, append([]string{"login", "--email", testEmail}, extra...)...)
}

func (h *harness) runIn(t *testing.T, stdin io.Reader, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errb, Stdin: stdin, Dirs: h.dirs,
		SourceEnv: sources.DefaultEnv(),
		Exec: func(path string, argv, env []string) error {
			h.execed, h.execEnv = argv, env
			return nil
		}}
	code := app.Run(context.Background(), args)
	return code, out.String(), errb.String()
}

func (h *harness) configure(t *testing.T, extra ...string) {
	args := append([]string{"configure", "--gateway", h.gw.GatewayURL(), "--org", h.gw.OrgID, "--rule", h.gw.RuleID,
		"--audience", h.gw.Audience, "--default"}, extra...)
	if code, _, e := h.run(t, "", args...); code != 0 {
		t.Fatalf("configure: %s", e)
	}
}

func (h *harness) tokenFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "jwt")
	if err := os.WriteFile(p, []byte(h.gw.PlatformAssertion("sa", time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokenPrintsOnlyTheToken(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	code, out, errOut := h.run(t, "", "token", "--source", "k8s:"+h.tokenFile(t))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.HasPrefix(out, "acog_fat_") || strings.Count(out, "\n") != 1 || strings.Contains(strings.TrimSpace(out), " ") {
		t.Fatalf("stdout must be exactly the token and a newline: %q", out)
	}
}

func TestTokenFailureExitsNonZeroWithEmptyStdout(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	code, out, errOut := h.run(t, "", "token", "--source", "file:/nonexistent")
	if code == 0 || out != "" || errOut == "" {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errOut)
	}
	// signed-out signin source
	code, out, errOut = h.run(t, "", "token", "--source", "signin")
	if code == 0 || out != "" || !strings.Contains(errOut, "acog login") {
		t.Fatalf("signed out: code %d stdout %q stderr %q", code, out, errOut)
	}
}

func TestLoginTokenLogout(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	code, _, errOut := h.login(t)
	if code != 0 {
		t.Fatalf("login: %s", errOut)
	}
	if !strings.Contains(errOut, "stored in: owner-only files") {
		t.Fatalf("storage location not reported: %s", errOut)
	}
	code, out, errOut := h.run(t, "", "token")
	if code != 0 || !strings.HasPrefix(out, "acog_fat_") {
		t.Fatalf("token after login: %d %q %s", code, out, errOut)
	}
	if h.gw.TokenCount() != 1 {
		t.Fatalf("token after login should come from the cache seeded by login (mints %d)", h.gw.TokenCount())
	}
	code, out, _ = h.run(t, "", "status")
	if code != 0 || !strings.Contains(out, "signed in:      true") {
		t.Fatalf("status: %s", out)
	}
	code, _, errOut = h.run(t, "", "logout")
	if code != 0 || strings.TrimSpace(errOut) != logoutTold {
		t.Fatalf("logout: %s", errOut)
	}
	// A revoke answer of 200 cannot prove the sign-in ended (RFC 7009), so the
	// message must not claim it did.
	if strings.Contains(errOut, "ended") {
		t.Fatalf("logout claims more than a revoke answer proves: %s", errOut)
	}
	ids := h.gw.GrantIDs()
	if len(ids) != 1 || !h.gw.GrantRevoked(ids[0]) {
		t.Fatal("logout did not revoke the grant")
	}
	if code, _, _ := h.run(t, "", "token"); code == 0 {
		t.Fatal("token still served after logout")
	}
}

func TestLogoutGatewayUnreachable(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	if code, _, errOut := h.login(t); code != 0 {
		t.Fatalf("login: %s", errOut)
	}
	h.gw.Close()
	code, _, errOut := h.run(t, "", "logout")
	if code != 0 || strings.TrimSpace(errOut) != logoutNotTold {
		t.Fatalf("logout with the gateway down: code %d stderr %q", code, errOut)
	}
	if _, out, _ := h.run(t, "", "status"); !strings.Contains(out, "signed in:      false") {
		t.Fatalf("local credentials left after logout: %s", out)
	}
}

func TestExecSetsEnvAndDropsCompetingCredentials(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "should-be-dropped")
	t.Setenv("ANTHROPIC_FEDERATION_RULE_ID", "fdr_other")
	code, _, errOut := h.run(t, "", "exec", "--source", "k8s:"+h.tokenFile(t), "--", "sh", "-c", "true")
	if code != 0 {
		t.Fatalf("exec: %s", errOut)
	}
	if len(h.execed) != 3 || h.execed[0] != "sh" {
		t.Fatalf("argv %v", h.execed)
	}
	env := strings.Join(h.execEnv, "\n")
	for _, want := range []string{"ANTHROPIC_BASE_URL=" + h.gw.GatewayURL(), "OPENAI_BASE_URL=" + h.gw.GatewayURL() + "/v1",
		"ANTHROPIC_API_KEY=acog_fat_", "OPENAI_API_KEY=acog_fat_", "ACOG_API_KEY=acog_fat_"} {
		if !strings.Contains(env, want) {
			t.Fatalf("missing %s", want)
		}
	}
	for _, bad := range []string{"should-be-dropped", "fdr_other"} {
		if strings.Contains(env, bad) {
			t.Fatalf("competing credential %s passed to the child", bad)
		}
	}
}

// Scenario 4 (reboot): the proxy's local key is stable across runs, so a
// client configured once keeps working.
func TestProxyLocalKeyStable(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	_, k1, _ := h.run(t, "", "proxy", "--show-key")
	_, k2, _ := h.run(t, "", "proxy", "--show-key")
	if k1 == "" || k1 != k2 || !strings.HasPrefix(k1, "acogproxy_") {
		t.Fatalf("local key not stable: %q %q", k1, k2)
	}
	code, _, errOut := h.run(t, "", "proxy", "--listen", "0.0.0.0:0")
	if code == 0 || !strings.Contains(errOut, "loopback") {
		t.Fatalf("non-loopback listen: %d %s", code, errOut)
	}
}

func TestEnrollFromStdinThenRegisteredToken(t *testing.T) {
	h := newHarness(t)
	if code, _, e := h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default"); code != 0 {
		t.Fatal(e)
	}
	code, _, errOut := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code != 0 {
		t.Fatalf("enroll: %s", errOut)
	}
	if strings.Contains(errOut, "visible to other users") {
		t.Fatal("stdin code warned as if on argv")
	}
	// the profile now defaults to the registered source
	code, out, errOut := h.run(t, "", "token")
	if code != 0 || !strings.HasPrefix(out, "acog_fat_") {
		t.Fatalf("registered token: %d %q %s", code, out, errOut)
	}
	code, out, _ = h.run(t, "", "status")
	if code != 0 || !strings.Contains(out, "registered:     lineage lin_") {
		t.Fatalf("status: %s", out)
	}
	code, _, errOut = h.run(t, "", "enroll", "--rollover")
	if code != 0 || !strings.Contains(errOut, "rolled the host key") {
		t.Fatalf("rollover: %d %s", code, errOut)
	}
}

func TestEnrollCodeOnArgvWarns(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	_, _, errOut := h.run(t, "", "enroll", "--code", h.gw.NewEnrollmentCode("fdr_raaaaaaaaaaaaaaaaaaaaa"))
	if !strings.Contains(errOut, "visible to other users") {
		t.Fatalf("no argv warning: %s", errOut)
	}
}

func TestConfigureRejectsBadInput(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{
		{"configure", "--gateway", "http://insecure.example"},
		{"configure", "--source", "bogus"},
		{"configure", "--profile", "../x", "--gateway", "https://g.example"},
	} {
		if code, _, _ := h.run(t, "", args...); code == 0 {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestFederatedSourceNeedsRuleAndOrg(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	code, _, errOut := h.run(t, "", "token", "--source", "env:X")
	if code == 0 || !strings.Contains(errOut, "--org") {
		t.Fatalf("%d %s", code, errOut)
	}
}

// The console prints `acog token --source <src> --rule … --org …`;
// no profile is needed.
func TestTokenFlagsWithoutProfile(t *testing.T) {
	h := newHarness(t)
	t.Setenv("ACOG_AUDIENCE", h.gw.Audience)
	code, out, errOut := h.run(t, "", "token", "--source", "k8s:"+h.tokenFile(t),
		"--gateway", h.gw.GatewayURL(), "--rule", h.gw.RuleID, "--org", h.gw.OrgID)
	if code != 0 || !strings.HasPrefix(out, "acog_fat_") {
		t.Fatalf("flags: %d %q %s", code, out, errOut)
	}
}

func TestTokenFromAnthropicEnv(t *testing.T) {
	h := newHarness(t)
	t.Setenv("ACOG_AUDIENCE", h.gw.Audience)
	t.Setenv("ANTHROPIC_BASE_URL", h.gw.GatewayURL()+"/anthropic")
	t.Setenv("ANTHROPIC_FEDERATION_RULE_ID", h.gw.RuleID)
	t.Setenv("ANTHROPIC_ORGANIZATION_ID", h.gw.OrgID)
	code, out, errOut := h.run(t, "", "token", "--source", "k8s:"+h.tokenFile(t))
	if code != 0 || !strings.HasPrefix(out, "acog_fat_") {
		t.Fatalf("ANTHROPIC_* env: %d %q %s", code, out, errOut)
	}
}

// Red-team finding 8: a squatted proxy port is explained, and the local key
// can be rotated.
func TestProxyBusyPortAndRotateKey(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	_, k1, _ := h.run(t, "", "proxy", "--show-key")
	squat, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer squat.Close()
	// Design decision: refuse to start, exit non-zero, and
	// name --listen.
	code, _, errOut := h.run(t, "", "proxy", "--listen", squat.Addr().String())
	if code == 0 || !strings.Contains(errOut, "not starting") || !strings.Contains(errOut, "--listen") {
		t.Fatalf("busy port: %d %s", code, errOut)
	}
	code, k2, _ := h.run(t, "", "proxy", "--rotate-key")
	_, k3, _ := h.run(t, "", "proxy", "--show-key")
	if code != 0 || k2 == k1 || k3 != k2 || !strings.HasPrefix(k2, "acogproxy_") {
		t.Fatalf("rotate: %d old %q new %q shown %q", code, k1, k2, k3)
	}
}

// Red-team finding 10: once a store is recorded, it is used from then on.
func TestRecordedSecretStoreIsUsed(t *testing.T) {
	h := newHarness(t)
	t.Setenv("ACOG_SECRET_STORE", "")
	if err := os.MkdirAll(h.dirs.Config, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dirs.Config, "secret-store"), []byte("file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.configure(t)
	if code, _, e := h.login(t); code != 0 {
		t.Fatal(e)
	}
	_, out, _ := h.run(t, "", "status")
	if !strings.Contains(out, "owner-only files") || !strings.Contains(out, "signed in:      true") {
		t.Fatalf("recorded file store not used: %s", out)
	}
}

// Red-team finding 9: a damaged registered-key state does not crash status.
func TestStatusSurvivesShortKid(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	dir := filepath.Join(h.dirs.Config, "registered", "default")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"lineage_id":"lin_x","kid":""}`), 0o600)
	if code, out, e := h.run(t, "", "status"); code != 0 || !strings.Contains(out, "lin_x") {
		t.Fatalf("status: %d %s %s", code, out, e)
	}
}

// Red-team finding 5: `acog token` answers within its deadline even when the
// gateway hangs, exits non-zero, and prints nothing on stdout.
func TestTokenDeadline(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	old := tokenDeadline
	tokenDeadline = 700 * time.Millisecond
	t.Cleanup(func() { tokenDeadline = old })
	h.gw.Set(func(s *fakegw.Server) { s.ExchangeDelay = 3 * time.Second })
	start := time.Now()
	code, out, _ := h.run(t, "", "token", "--source", "k8s:"+h.tokenFile(t))
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s past a %s deadline", d, tokenDeadline)
	}
	if code == 0 || out != "" {
		t.Fatalf("code %d stdout %q", code, out)
	}
}

func TestEnrollRolloverTakesProfileLock(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	if code, _, e := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-"); code != 0 {
		t.Fatal(e)
	}
	old := tokens.LockWait
	tokens.LockWait = 300 * time.Millisecond
	t.Cleanup(func() { tokens.LockWait = old })
	l, err := lock.Acquire(context.Background(), tokens.LockPath(h.dirs, "default"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut := h.run(t, "", "enroll", "--rollover")
	l.Release()
	if code == 0 || !strings.Contains(errOut, "busy") {
		t.Fatalf("rollover ran without the profile lock: %d %s", code, errOut)
	}
}

// Round-2 F1 + F6: enrolment records its gateway; a rollover aimed at any
// other gateway (flag, env) is refused before anything is sent.
func TestEnrolRecordsGatewayAndRolloverRefusesOthers(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--source", "registered", "--default") // source preset, no gateway
	t.Setenv("ACOG_GATEWAY_URL", h.gw.GatewayURL())
	if code, _, e := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-"); code != 0 {
		t.Fatal(e)
	}
	t.Setenv("ACOG_GATEWAY_URL", "")
	if code, out, e := h.run(t, "", "token"); code != 0 || !strings.HasPrefix(out, "acog_fat_") {
		t.Fatalf("enrolled gateway not recorded: %d %q %s", code, out, e)
	}
	var hits atomic.Int32
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(400) }))
	defer rogue.Close()
	code, _, errOut := h.run(t, "", "enroll", "--rollover", "--gateway", rogue.URL)
	if code == 0 || !strings.Contains(errOut, "enrolled with") || hits.Load() != 0 {
		t.Fatalf("rollover to another gateway: code %d hits %d %s", code, hits.Load(), errOut)
	}
}

// Round-2 F7: logout leaves no usable cached token for the sign-in's gateway.
func TestLogoutClearsSigninGatewayCache(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	h.login(t)
	if code, _, _ := h.run(t, "", "token"); code != 0 {
		t.Fatal("token")
	}
	if code, _, e := h.run(t, "", "logout", "--gateway", "https://elsewhere.example/gateway"); code != 0 {
		t.Fatal(e)
	}
	if code, out, _ := h.run(t, "", "token"); code == 0 || out != "" {
		t.Fatalf("a cached token survived logout: %q", out)
	}
	ents, _ := os.ReadDir(filepath.Join(h.dirs.State, "tokens"))
	if len(ents) != 0 {
		t.Fatalf("token cache files left after logout: %v", ents)
	}
}

// Round-2 F11: text from the gateway cannot put escape sequences on the terminal.
func TestGatewayTextIsSanitized(t *testing.T) {
	if got := gwclient.Clean("ok\x1b]8;;https://evil.example\x07click\x1b]8;;\x07"); strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("escape sequence kept: %q", got)
	}
}

// Round-2 F9 (marker-keychain): a recorded keychain choice is never silently
// replaced by files when the keychain is unreachable. Only testable where no
// keychain is reachable (Linux without a D-Bus session, as in CI).
func TestRecordedKeychainUnavailableFails(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		t.Skip("needs a host with no reachable keychain (Linux without a D-Bus session, as in CI)")
	}
	h := newHarness(t)
	t.Setenv("ACOG_SECRET_STORE", "")
	_ = os.MkdirAll(h.dirs.Config, 0o700)
	_ = os.WriteFile(filepath.Join(h.dirs.Config, "secret-store"), []byte("keychain\n"), 0o600)
	h.configure(t)
	code, _, errOut := h.run(t, "", "token", "--source", "signin")
	if code == 0 || !strings.Contains(errOut, "OS keychain") {
		t.Fatalf("fell back silently: %d %s", code, errOut)
	}
}

// Round-3 finding 2: gateway-supplied ids are validated at enrolment, and
// status never prints control characters even from a tampered state file.
func TestEnrolValidatesIdsAndStatusIsClean(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	h.gw.Set(func(s *fakegw.Server) { s.EnrollLineage = "lin_\x1b[2J\x1b[31mPWNED" })
	code, _, errOut := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code == 0 || strings.ContainsRune(errOut, 0x1b) || !strings.Contains(errOut, "invalid lineage_id") {
		t.Fatalf("escape-laden lineage accepted: %d %q", code, errOut)
	}
	dir := filepath.Join(h.dirs.Config, "registered", "default")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "state.json"),
		[]byte(`{"lineage_id":"lin_\u001b]8;;https://evil.example\u0007x","federation_rule_id":"fdr_\u001b[2J","kid":"abcdefghijk","gateway":"https://g.example/\u001b[2J"}`), 0o600)
	_, out, _ := h.run(t, "", "status")
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("status printed control characters: %q", out)
	}
}

// Round-3 finding 8: enrolment never repoints a profile used for sign-in.
func TestEnrolRefusesSigninProfile(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	h.login(t)
	code, _, errOut := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code == 0 || !strings.Contains(errOut, "holds a sign-in") {
		t.Fatalf("enrolled over a sign-in profile: %d %s", code, errOut)
	}
	h.run(t, "", "configure", "--profile", "ci", "--source", "github-actions")
	code, _, errOut = h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--profile", "ci", "--code", "-")
	if code == 0 || !strings.Contains(errOut, "--source github-actions") {
		t.Fatalf("enrolled over a federated profile: %d %s", code, errOut)
	}
	code, _, errOut = h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--profile", "host", "--gateway", h.gw.GatewayURL(), "--code", "-")
	if code != 0 {
		t.Fatalf("enrol on a fresh profile: %s", errOut)
	}
}

// Round-4 finding 13: the enrol refusal fails closed (a fallback-only sign-in
// counts) and is checked under the profile lock.
func TestEnrolRefusesFallbackOnlySignin(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	d := filepath.Join(h.dirs.Config, "signin", "default")
	_ = os.MkdirAll(d, 0o700)
	_ = os.WriteFile(filepath.Join(d, "JKT.refresh-token"), []byte("acog_grt_x"), 0o600)
	code, _, errOut := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code == 0 || !strings.Contains(errOut, "holds a sign-in") {
		t.Fatalf("enrolled over a fallback-only sign-in: %d %s", code, errOut)
	}
}

// Round-5 finding 7 (M5, M6): enrolment refuses when it cannot tell whether
// the profile holds a sign-in.
func TestEnrolFailsClosedOnStoreErrors(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	t.Setenv("ACOG_SECRET_STORE", "bogus") // the store cannot be opened
	code, _, errOut := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code == 0 || !strings.Contains(errOut, "cannot check whether profile") {
		t.Fatalf("enrolled with no readable store: %d %s", code, errOut)
	}
	t.Setenv("ACOG_SECRET_STORE", "file")
	// the refresh-token item exists but cannot be read
	_ = os.MkdirAll(filepath.Join(h.dirs.Config, "secrets", "default.refresh-token"), 0o700)
	code, _, errOut = h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code == 0 || !strings.Contains(errOut, "cannot check whether profile") {
		t.Fatalf("enrolled with an unreadable sign-in item: %d %s", code, errOut)
	}
}

// `acog proxy --check` is a startup probe: exit 0 once the address accepts.
func TestProxyCheck(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if code, _, e := h.run(t, "", "proxy", "--check", "--listen", addr); code != 0 {
		t.Fatalf("listening address reported down: %s", e)
	}
	ln.Close()
	if code, _, _ := h.run(t, "", "proxy", "--check", "--listen", addr); code == 0 {
		t.Fatal("closed address reported up")
	}
}

// Round-6 finding 9: configure writes the profile every other command reads.
func TestConfigureHonoursACOGProfile(t *testing.T) {
	h := newHarness(t)
	t.Setenv("ACOG_PROFILE", "ci")
	if code, _, e := h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--org", "org_ci"); code != 0 {
		t.Fatal(e)
	}
	_, out, _ := h.run(t, "", "status")
	if !strings.Contains(out, "profile:        ci") || !strings.Contains(out, "org_ci") {
		t.Fatalf("configure and status disagree on the profile: %s", out)
	}
}

// Round-6 finding 6 (E3): a sign-in held only in the store (no fallback file)
// still blocks enrolment.
func TestEnrolRefusesStoreOnlySignin(t *testing.T) {
	h := newHarness(t)
	h.run(t, "", "configure", "--gateway", h.gw.GatewayURL(), "--default")
	_ = os.MkdirAll(filepath.Join(h.dirs.Config, "secrets"), 0o700)
	_ = os.WriteFile(filepath.Join(h.dirs.Config, "secrets", "default.refresh-token"), []byte("acog_grt_x"), 0o600)
	code, _, errOut := h.run(t, h.gw.NewEnrollmentCode("fdr_reg9aaaaaaaaaaaaaaaaaa")+"\n", "enroll", "--code", "-")
	if code == 0 || !strings.Contains(errOut, "holds a sign-in") {
		t.Fatalf("enrolled over a store-only sign-in: %d %s", code, errOut)
	}
}

func TestLoginDeviceFlow(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	h.gw.Set(func(s *fakegw.Server) { s.DeviceInterval = 1 })
	go func() {
		for i := 0; i < 200; i++ {
			if c := h.gw.LastUserCode(); c != "" && h.gw.ApproveDevice(c, h.gw.OrgID) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	code, _, errOut := h.run(t, "", "login", "--device")
	if code != 0 {
		t.Fatalf("login --device: %s", errOut)
	}
	for _, want := range []string{h.gw.GatewayURL() + "/device", "and enter the code:", "Waiting for approval", "Signed in (profile"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	if code, out, _ := h.run(t, "", "token"); code != 0 || !strings.HasPrefix(out, "acog_fat_") {
		t.Fatalf("token after device login: %d %q", code, out)
	}
}

func TestLoginWithoutTerminalInputExplains(t *testing.T) {
	h := newHarness(t)
	h.configure(t)
	code, out, errOut := h.run(t, "", "login")
	if code == 0 || out != "" || !strings.Contains(errOut, "run `acog login` in a terminal") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errOut)
	}
}
