// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package main

import (
	"os"
	"strings"
	"testing"
)

// The install names the console prints must match what the release
// publishes and what the README tells users.
func TestPublishedNames(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n") // Windows checkouts use CRLF
	}
	gr, rel, readme := read("../../.goreleaser.yaml"), read("../../.github/workflows/release.yml"), read("../../README.md")
	for _, want := range []string{"owner: Tessarac-LLC\n      name: homebrew-tap", "name: acog\n"} {
		if !strings.Contains(gr, want) {
			t.Errorf(".goreleaser.yaml lacks %q", want)
		}
	}
	for _, want := range []string{"repositories: homebrew-tap", "IMAGE: docker.io/tessarac/acog\n"} {
		if !strings.Contains(rel, want) {
			t.Errorf("release.yml lacks %q", want)
		}
	}
	for _, want := range []string{"brew install --cask tessarac-llc/tap/acog", "docker.io/tessarac/acog"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README lacks %q", want)
		}
	}
	for name, s := range map[string]string{"goreleaser": gr, "release.yml": rel, "README": readme} {
		for _, stale := range []string{"homebrew-acog", "tessarac/acog/acog", "acog-cli:"} {
			if strings.Contains(s, stale) {
				t.Errorf("%s still names %q", name, stale)
			}
		}
	}
}

// macOSTrustProblems lists what would let a macOS binary reach users without
// Apple's checks: the cask clearing the quarantine flag itself, notarization
// not configured, or a full release able to run without the notarization
// secrets.
func macOSTrustProblems(goreleaser, release string) []string {
	var problems []string
	for _, bad := range []string{"com.apple.quarantine", "install_steps", "postflight"} {
		if strings.Contains(goreleaser, bad) {
			problems = append(problems, ".goreleaser.yaml: the cask must not touch quarantine ("+bad+")")
		}
	}
	for _, want := range []string{"notarize:\n  macos:\n    - ids: [acog]", `isEnvSet "MACOS_SIGN_P12"`, "wait: true"} {
		if !strings.Contains(goreleaser, want) {
			problems = append(problems, ".goreleaser.yaml lacks "+want)
		}
	}
	_, guard, ok := strings.Cut(release, "- name: macOS signing and notarization secrets are set (releases)\n")
	if !ok {
		return append(problems, "release.yml: no secrets guard step")
	}
	guard, _, _ = strings.Cut(guard, "\n      - name:")
	if !strings.Contains(guard, "if: needs.verify.outputs.prerelease == 'false'") {
		problems = append(problems, "release.yml: the guard does not run for full releases")
	}
	for _, s := range []string{"MACOS_SIGN_P12", "MACOS_SIGN_PASSWORD", "MACOS_NOTARY_ISSUER_ID", "MACOS_NOTARY_KEY_ID", "MACOS_NOTARY_KEY"} {
		if !strings.Contains(guard, "secrets."+s) {
			problems = append(problems, "release.yml: the guard does not check "+s)
		}
	}
	return problems
}

func TestMacOSReleasesAreNotarized(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	if p := macOSTrustProblems(read("../../.goreleaser.yaml"), read("../../.github/workflows/release.yml")); len(p) > 0 {
		t.Errorf("%v", p)
	}
	// The earlier configuration (quarantine cleared by the cask, nothing notarized) must be caught.
	old := "    hooks:\n      post:\n        install_steps: |\n          run \"/usr/bin/xattr\", args: [\"-d\", \"com.apple.quarantine\", \"acog\"]\n"
	if p := macOSTrustProblems(old, "- name: goreleaser release\n"); len(p) < 3 {
		t.Errorf("old configuration not caught: %v", p)
	}
}
