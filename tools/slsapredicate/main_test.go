// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package main

import (
	"strings"
	"testing"
	"time"
)

func TestPredicate(t *testing.T) {
	vals := map[string]string{
		"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "Tessarac-LLC/acog-cli",
		"GITHUB_REF": "refs/tags/v0.1.0", "GITHUB_SHA": "abc123",
		"GITHUB_WORKFLOW_REF": "Tessarac-LLC/acog-cli/.github/workflows/release.yml@refs/tags/v0.1.0",
		"GITHUB_RUN_ID":       "9", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "push",
		"GITHUB_REPOSITORY_ID": "1", "GITHUB_REPOSITORY_OWNER_ID": "2", "STARTED_ON": "2026-12-26T10:00:00Z",
	}
	p, err := build(func(k string) string { return vals[k] }, time.Date(2026, 12, 26, 10, 5, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	bd := p["buildDefinition"].(map[string]any)
	wf := bd["externalParameters"].(map[string]any)["workflow"].(map[string]any)
	if wf["path"] != ".github/workflows/release.yml" || wf["ref"] != "refs/tags/v0.1.0" {
		t.Fatalf("workflow %v", wf)
	}
	dep := bd["resolvedDependencies"].([]any)[0].(map[string]any)
	if dep["digest"].(map[string]any)["gitCommit"] != "abc123" {
		t.Fatal("commit")
	}
	rd := p["runDetails"].(map[string]any)
	if !strings.HasSuffix(rd["builder"].(map[string]any)["id"].(string), "release.yml@refs/tags/v0.1.0") {
		t.Fatal("builder id")
	}

	delete(vals, "GITHUB_SHA")
	if _, err := build(func(k string) string { return vals[k] }, time.Now()); err == nil {
		t.Fatal("missing env accepted")
	}
	vals["GITHUB_SHA"] = "x"
	vals["GITHUB_WORKFLOW_REF"] = "Other/repo/.github/workflows/x.yml@refs/heads/main"
	if _, err := build(func(k string) string { return vals[k] }, time.Now()); err == nil {
		t.Fatal("foreign workflow accepted")
	}
}
