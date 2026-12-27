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

// caskStepProblems lists calls in the cask's install steps that Homebrew 7
// cannot load: its install-step DSL accepts only canonical step calls (run,
// remove, …) with paths relative to the staged directory, so a cask using
// system_command or interpolating staged_path is "unreadable" and
// `brew install --cask` fails.
func caskStepProblems(goreleaser string) []string {
	_, after, ok := strings.Cut(goreleaser, "install_steps: |\n")
	if !ok {
		return []string{"no install_steps hook"}
	}
	block, _, _ := strings.Cut(after, "\n\n")
	var problems []string
	for _, bad := range []string{"system_command", "staged_path", "OS.mac?"} {
		if strings.Contains(block, bad) {
			problems = append(problems, bad)
		}
	}
	if !strings.Contains(block, `run "/usr/bin/xattr"`) {
		problems = append(problems, "no quarantine-clearing run step")
	}
	return problems
}

func TestCaskStepsLoadInHomebrew7(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p := caskStepProblems(strings.ReplaceAll(string(b), "\r\n", "\n")); len(p) > 0 {
		t.Errorf(".goreleaser.yaml cask install_steps: %v", p)
	}
	// The form that Homebrew 7 refuses to load must be caught.
	old := "install_steps: |\n  if OS.mac?\n    system_command \"/usr/bin/xattr\", args: [\"-d\", \"com.apple.quarantine\", \"#{staged_path}/acog\"]\n  end\n\nwinget:"
	if p := caskStepProblems(old); len(p) == 0 {
		t.Error("the system_command/staged_path form was not reported")
	}
}
