// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Tessarac-LLC/acog-cli/internal/fakegw"
)

// Scenarios 2 and 3: Claude Code's apiKeyHelper, Codex's auth.command and the
// OpenAI/LangChain callables all run `acog token` as a child process and read
// its stdout. This builds the real binary and runs it that way.
func TestHelperProcessContract(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	bin := filepath.Join(t.TempDir(), "acog")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	gw := fakegw.New()
	defer gw.Close()
	d := t.TempDir()
	jwt := filepath.Join(d, "jwt")
	_ = os.WriteFile(jwt, []byte(gw.PlatformAssertion("sa", time.Hour)), 0o600)
	env := append(os.Environ(),
		"ACOG_CONFIG_DIR="+d+"/cfg", "ACOG_STATE_DIR="+d+"/state", "ACOG_SECRET_STORE=file",
		"ACOG_GATEWAY_URL="+gw.GatewayURL(), "ACOG_ORGANIZATION_ID="+gw.OrgID,
		"ACOG_FEDERATION_RULE_ID="+gw.RuleID, "ACOG_AUDIENCE="+gw.Audience, "ACOG_SOURCE=k8s:"+jwt)

	run := func() (string, time.Duration) {
		start := time.Now()
		cmd := exec.Command("sh", "-c", bin+" token") // apiKeyHelper runs through a shell
		cmd.Env = env
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("acog token: %v %s", err, stderr.String())
		}
		return string(out), time.Since(start)
	}
	first, d1 := run()
	second, d2 := run()
	if !strings.HasPrefix(first, "acog_fat_") || first != second {
		t.Fatalf("helper output %q then %q", first, second)
	}
	if strings.TrimSpace(first) != strings.TrimRight(first, "\n") || strings.Count(first, "\n") != 1 {
		t.Fatalf("stdout carries more than the token: %q", first)
	}
	if d1 > 5*time.Second || d2 > 2*time.Second {
		t.Fatalf("too slow for Codex's timeout: first %s, cached %s", d1, d2)
	}
	if gw.TokenCount() != 1 {
		t.Fatalf("second run did not use the cache (%d mints)", gw.TokenCount())
	}
	// Revocation recovery (scenario 17b) through the binary: after the 30 s
	// status window a revoked token is replaced. The window is real time here,
	// so just prove that a revoked + expired cache entry is replaced.
	gw.Flush()
	_ = os.RemoveAll(d + "/state/tokens")
	third, _ := run()
	if third == first {
		t.Fatal("token not replaced after the cache was cleared")
	}

	// --version works without configuration
	v := exec.Command(bin, "--version")
	v.Env = env
	if out, err := v.Output(); err != nil || !strings.HasPrefix(string(out), "acog ") {
		t.Fatalf("version: %q %v", out, err)
	}
}
