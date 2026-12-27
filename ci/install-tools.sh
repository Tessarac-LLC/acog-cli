#!/bin/sh
# Install pinned release tools into /usr/local/bin, checking each download
# against the SHA-256 published by its project (recorded here when the pin was
# chosen). Usage: ci/install-tools.sh goreleaser [cosign]
set -eu

GORELEASER_VERSION=v2.20.6
COSIGN_VERSION=v3.1.6

case "$(uname -m)" in
  x86_64 | amd64)
    GR_ASSET=goreleaser_Linux_x86_64.tar.gz
    GR_SHA=73322553fcadde34cb79b8f889d97f08065d9eb33d54aa99a14500fd3c3def02
    CS_ASSET=cosign-linux-amd64
    CS_SHA=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
    ;;
  aarch64 | arm64)
    GR_ASSET=goreleaser_Linux_arm64.tar.gz
    GR_SHA=c2186d626995175f51927d895e2a596dd2cf9da3be076349a39a20e7e0562b1b
    CS_ASSET=cosign-linux-arm64
    CS_SHA=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
    ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() { # <url> <file> <sha256>
  curl -fsSL --retry 3 --connect-timeout 20 -o "$tmp/$2" "$1"
  echo "$3  $tmp/$2" | sha256sum -c -
}

for tool in "$@"; do
  case "$tool" in
    goreleaser)
      fetch "https://github.com/goreleaser/goreleaser/releases/download/$GORELEASER_VERSION/$GR_ASSET" "$GR_ASSET" "$GR_SHA"
      tar -xzf "$tmp/$GR_ASSET" -C "$tmp" goreleaser
      install -m 0755 "$tmp/goreleaser" /usr/local/bin/goreleaser
      ;;
    cosign)
      fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/$CS_ASSET" "$CS_ASSET" "$CS_SHA"
      install -m 0755 "$tmp/$CS_ASSET" /usr/local/bin/cosign
      ;;
    *) echo "unknown tool $tool" >&2; exit 1 ;;
  esac
done
