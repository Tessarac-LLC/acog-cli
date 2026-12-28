#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# Every source file carries the SPDX license identifier and copyright line.
set -eu
missing=$(git ls-files '*.go' '*.sh' Dockerfile .goreleaser.yaml '.github/workflows/*.yml' |
  while IFS= read -r f; do
    head -n 5 "$f" | grep -q 'SPDX-License-Identifier: Apache-2.0' &&
      head -n 5 "$f" | grep -q 'Copyright [0-9]\{4\} Tessarac' || echo "$f"
  done)
[ -z "$missing" ] || { printf 'missing SPDX/copyright header:\n%s\n' "$missing"; exit 1; }
echo "license headers: ok"
