#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# Writes THIRD_PARTY_LICENSES.md: the license of every Go module linked into
# acog on any release platform, plus the Go standard library's. CI runs this
# and fails if the committed file differs, so the file cannot go stale.
set -eu
export GOWORK=off
out="${1:-THIRD_PARTY_LICENSES.md}"
root="$(go env GOROOT)"
golic="$root/LICENSE"
[ -f "$golic" ] || golic="$root/../LICENSE" # Homebrew's layout
[ -f "$golic" ] || { echo "cannot find the Go LICENSE under $root" >&2; exit 1; }
{
  echo "# Third-party licenses"
  echo
  echo "The acog binary includes the Go standard library and these Go modules (\`go list -deps\` of ./cmd/acog for every release platform). Each license text follows."
  echo
  echo "## Go standard library"
  echo
  echo '```'
  cat "$golic"
  echo '```'
  echo
  for os in linux darwin windows; do
    GOOS=$os go list -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./cmd/acog
  done | grep -v '^github.com/Tessarac-LLC/acog-cli' | grep -v '^$' | sort -u |
  while read -r mod ver; do
    dir="$(go list -m -f '{{.Dir}}' "$mod@$ver")"
    lic="$(ls "$dir" | grep -i -E '^(LICENSE|LICENCE|COPYING)' | head -1 || true)"
    [ -n "$lic" ] || { echo "no license file for $mod $ver" >&2; exit 1; }
    echo "## $mod $ver"
    echo
    echo '```'
    cat "$dir/$lic"
    echo '```'
    echo
    # Apache-2.0 §4(d): a module's NOTICE file travels with it.
    for n in $(ls "$dir" | grep -i -E '^NOTICE' || true); do
      echo "### $mod $ver: $n"
      echo
      echo '```'
      cat "$dir/$n"
      echo '```'
      echo
    done
  done
} > "$out"
