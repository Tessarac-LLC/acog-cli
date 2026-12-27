#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# Check a Homebrew formula written by ci/brew-formula.sh: brew style, brew
# audit --strict (plus --new, which also checks the URLs, when asked), then
# install it from the given source archive and run its test block.
#
#   ci/check-formula.sh <formula.rb> <source-archive> [--new]
#
# It uses a throwaway local tap; the source archive is placed in Homebrew's
# download cache, so nothing is fetched from a (possibly private) release, and
# brew still checks it against the formula's sha256. Run on macOS.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 <formula.rb> <source-archive> [--new]" >&2; exit 2; }
formula=$1 src=$2 new=${3:-}
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1

tap=acog-check/local
name="$tap/acog"
brew tap-new --no-git "$tap" > /dev/null
trap 'brew uninstall --force acog > /dev/null 2>&1 || true; brew untap --force "$tap" > /dev/null 2>&1 || true' EXIT
brew trust --tap "$tap" > /dev/null
dir="$(brew --repo "$tap")"
mkdir -p "$dir/Formula"
cp "$formula" "$dir/Formula/acog.rb"

brew style "$name"
if [ "$new" = --new ]; then
  brew audit --strict --new --formula "$name"
else
  brew audit --strict --formula "$name"
fi
cp "$src" "$(brew --cache --formula "$name")"
brew install "$name"
brew test "$name"
"$(brew --prefix)/bin/acog" --version
