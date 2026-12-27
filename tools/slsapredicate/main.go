// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Command slsapredicate prints a SLSA v1 provenance predicate for the release
// job that is running, from the GitHub Actions environment. cosign attest-blob
// wraps it in an in-toto statement whose subject is each released file and
// signs it keylessly with the job's identity.
//
// Fields follow the GitHub Actions workflow build type
// (https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type env func(string) string

func build(get env, now time.Time) (map[string]any, error) {
	need := []string{"GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA", "GITHUB_WORKFLOW_REF",
		"GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME", "GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY_OWNER_ID"}
	var missing []string
	for _, k := range need {
		if get(k) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("not running in GitHub Actions (missing %s)", strings.Join(missing, ", "))
	}
	server, repo, ref, sha := get("GITHUB_SERVER_URL"), get("GITHUB_REPOSITORY"), get("GITHUB_REF"), get("GITHUB_SHA")
	wfRef := get("GITHUB_WORKFLOW_REF") // owner/repo/.github/workflows/release.yml@refs/tags/v1.2.3
	path, _, ok := strings.Cut(strings.TrimPrefix(wfRef, repo+"/"), "@")
	if !ok || !strings.HasPrefix(path, ".github/workflows/") {
		return nil, errors.New("GITHUB_WORKFLOW_REF is not this repository's workflow")
	}
	started := get("STARTED_ON")
	if started == "" {
		started = now.UTC().Format(time.RFC3339)
	}
	if _, err := time.Parse(time.RFC3339, started); err != nil {
		return nil, fmt.Errorf("STARTED_ON: %w", err)
	}
	return map[string]any{
		"buildDefinition": map[string]any{
			"buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
			"externalParameters": map[string]any{
				"workflow": map[string]any{"ref": ref, "repository": server + "/" + repo, "path": path},
			},
			"internalParameters": map[string]any{
				"github": map[string]any{
					"event_name":          get("GITHUB_EVENT_NAME"),
					"repository_id":       get("GITHUB_REPOSITORY_ID"),
					"repository_owner_id": get("GITHUB_REPOSITORY_OWNER_ID"),
				},
			},
			"resolvedDependencies": []any{map[string]any{
				"uri":    "git+" + server + "/" + repo + "@" + ref,
				"digest": map[string]any{"gitCommit": sha},
			}},
		},
		"runDetails": map[string]any{
			"builder": map[string]any{"id": server + "/" + wfRef},
			"metadata": map[string]any{
				"invocationId": server + "/" + repo + "/actions/runs/" + get("GITHUB_RUN_ID") + "/attempts/" + get("GITHUB_RUN_ATTEMPT"),
				"startedOn":    started,
				"finishedOn":   now.UTC().Format(time.RFC3339),
			},
		},
	}, nil
}

func main() {
	p, err := build(os.Getenv, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "slsapredicate:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(p)
}
