#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# Print the Homebrew formula for one acog release: it builds acog from the
# release's signed source archive with the same flags and version stamp as the
# release binaries, so `acog --version` matches them exactly. Building on the
# user's Mac needs no Apple Developer ID.
#
#   ci/brew-formula.sh <tag> <source-archive-sha256> <commit> <commit-date>
#
# <commit-date> is the commit date in UTC, RFC 3339 with a Z suffix
# (GoReleaser's {{ .CommitDate }}).
set -eu

[ $# -eq 4 ] || { echo "usage: $0 <tag> <sha256> <commit> <commit-date>" >&2; exit 2; }
tag=$1 sha=$2 commit=$3 date=$4
version=${tag#v}

echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$' || { echo "bad tag: $tag" >&2; exit 2; }
echo "$sha" | grep -Eq '^[0-9a-f]{64}$' || { echo "bad sha256: $sha" >&2; exit 2; }
echo "$commit" | grep -Eq '^[0-9a-f]{40}$' || { echo "bad commit: $commit" >&2; exit 2; }
echo "$date" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' || { echo "bad date: $date" >&2; exit 2; }

cat <<EOF
# Written by the acog-cli release workflow for $tag; do not edit by hand.
class Acog < Formula
  desc "Keyless credential helper and local proxy for the ACOG gateway"
  homepage "https://github.com/Tessarac-LLC/acog-cli"
  url "https://github.com/Tessarac-LLC/acog-cli/releases/download/$tag/acog_${version}_source.tar.gz"
  sha256 "$sha"
  license "Apache-2.0"

  depends_on "go" => :build

  def install
    # The same build as the release binaries (.goreleaser.yaml).
    ENV["CGO_ENABLED"] = "0"
    ENV["GOWORK"] = "off"
    pkg = "github.com/Tessarac-LLC/acog-cli/internal/cli"
    # std_go_args adds -trimpath and -s -w.
    ldflags = %W[
      -X #{pkg}.Version=#{version}
      -X #{pkg}.Commit=$commit
      -X #{pkg}.Date=$date
    ]
    system "go", "build", *std_go_args(ldflags:), "./cmd/acog"
  end

  test do
    assert_equal "acog #{version} (commit $commit, built $date)",
                 shell_output("#{bin}/acog --version").strip
    assert_match "acog login", shell_output("#{bin}/acog login --help")
  end
end
EOF
