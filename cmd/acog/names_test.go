// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package main

import (
	"os"
	"regexp"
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
	formula := read("../../ci/brew-formula.sh")
	for _, want := range []string{"brew install tessarac-llc/tap/acog", "docker.io/tessarac/acog"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README lacks %q", want)
		}
	}
	// macOS installs build from source until the notarized cask ships.
	if strings.Contains(readme, "brew install --cask") {
		t.Error("README still tells users to install the cask")
	}
	if !strings.Contains(rel, "repos/Tessarac-LLC/homebrew-tap/contents/Formula/acog.rb") {
		t.Error("release.yml does not push the formula to the tap")
	}
	for name, s := range map[string]string{"goreleaser": gr, "release.yml": rel, "README": readme, "brew-formula.sh": formula} {
		for _, stale := range []string{"homebrew-acog", "tessarac/acog/acog", "acog-cli:"} {
			if strings.Contains(s, stale) {
				t.Errorf("%s still names %q", name, stale)
			}
		}
	}
}

// macOSTrustProblems lists what would let a macOS binary reach users without
// Apple's checks: the cask clearing the quarantine flag itself, a macOS build
// that runs without the signing secrets, notarization not configured, or a
// release that runs with only some of the secrets.
func macOSTrustProblems(goreleaser, release string) []string {
	var problems []string
	for _, bad := range []string{"com.apple.quarantine", "install_steps", "postflight"} {
		if strings.Contains(goreleaser, bad) {
			problems = append(problems, ".goreleaser.yaml: the cask must not touch quarantine ("+bad+")")
		}
	}
	for _, want := range []string{
		"  - id: acog-darwin\n    skip: '{{ not (isEnvSet \"MACOS_SIGN_P12\") }}'",
		"notarize:\n  macos:\n    - ids: [acog-darwin]",
		"wait: true",
		"homebrew_casks:\n  - name: acog\n    ids: [acog-darwin]",
	} {
		if !strings.Contains(goreleaser, want) {
			problems = append(problems, ".goreleaser.yaml lacks "+want)
		}
	}
	// darwin is built only by the build that is skipped without the secrets.
	if m := regexp.MustCompile(`goos: \[[^\]]*darwin`).FindAllString(goreleaser, -1); len(m) != 1 || m[0] != "goos: [darwin" {
		problems = append(problems, ".goreleaser.yaml: darwin must be built only by acog-darwin")
	}
	_, guard, ok := strings.Cut(release, "- name: macOS signing and notarization secrets are all set or all absent\n")
	if !ok {
		return append(problems, "release.yml: no secrets guard step")
	}
	guard, _, _ = strings.Cut(guard, "\n      - name:")
	if strings.Contains(guard, "if:") {
		problems = append(problems, "release.yml: the guard must run for every tag")
	}
	for _, s := range []string{"MACOS_SIGN_P12", "MACOS_SIGN_PASSWORD", "MACOS_NOTARY_ISSUER_ID", "MACOS_NOTARY_KEY_ID", "MACOS_NOTARY_KEY"} {
		if !strings.Contains(guard, "secrets."+s) {
			problems = append(problems, "release.yml: the guard does not check "+s)
		}
	}
	if !strings.Contains(guard, "*) echo \"::error::") {
		problems = append(problems, "release.yml: the guard does not stop a partial set of secrets")
	}
	if !strings.Contains(release, `skip="--skip=homebrew"`) {
		problems = append(problems, "release.yml: the cask is not skipped without macOS binaries")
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
	gr, rel := read("../../.goreleaser.yaml"), read("../../.github/workflows/release.yml")
	// An unsigned darwin build in the main build must be caught.
	unsigned := strings.Replace(gr, "goos: [linux, windows]", "goos: [linux, darwin, windows]", 1)
	if unsigned == gr || len(macOSTrustProblems(unsigned, rel)) == 0 {
		t.Error("a darwin target in the unsigned build was not caught")
	}
	// A guard that lets a partial set of secrets through must be caught.
	partial := strings.Replace(rel, `*) echo "::error::`, `*) echo "::warning::`, 1)
	if partial == rel || len(macOSTrustProblems(gr, partial)) == 0 {
		t.Error("a guard that allows some of the secrets was not caught")
	}
}

// The image and the Homebrew formula stamp the commit date the way the
// release binaries do (GoReleaser's {{ .CommitDate }}: UTC, RFC 3339, Z), so
// `acog --version` prints the same line everywhere. %cI would use the
// committer's own offset.
func TestBuildDatesMatchTheReleaseBinaries(t *testing.T) {
	const utc = "TZ=UTC git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd"
	for _, p := range []string{"../../.github/workflows/release.yml", "../../.github/workflows/ci.yml"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if strings.Contains(s, "%cI") || strings.Contains(s, "%aI") {
			t.Errorf("%s stamps a date with the committer's offset; use %q", p, utc)
		}
	}
	rel, _ := os.ReadFile("../../.github/workflows/release.yml")
	if n := strings.Count(string(rel), utc); n != 2 {
		t.Errorf("release.yml: want the UTC date for the formula and the image, found %d", n)
	}
}
