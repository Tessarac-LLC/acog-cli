// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package main

import (
	"os"
	"strings"
	"testing"
)

// The install names the console prints (contract) must match what the release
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
