#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# Install pinned release tools into $BINDIR (default /usr/local/bin), checking each download
# against the SHA-256 published by its project (recorded here when the pin was
# chosen). Usage: ci/install-tools.sh <tool>... (goreleaser cosign gitleaks trivy crane)
set -eu
BINDIR="${BINDIR:-/usr/local/bin}"
mkdir -p "$BINDIR"

GORELEASER_VERSION=v2.20.6
COSIGN_VERSION=v3.1.6
GITLEAKS_VERSION=8.30.1
TRIVY_VERSION=0.77.0
CRANE_VERSION=v0.22.1

case "$(uname -m)" in
  x86_64 | amd64)
    GR_ASSET=goreleaser_Linux_x86_64.tar.gz
    GR_SHA=73322553fcadde34cb79b8f889d97f08065d9eb33d54aa99a14500fd3c3def02
    CS_ASSET=cosign-linux-amd64
    CS_SHA=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
    GL_ASSET=gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz
    GL_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
    TV_ASSET=trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz
    TV_SHA=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    CR_ASSET=go-containerregistry_Linux_x86_64.tar.gz
    CR_SHA=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0
    ;;
  aarch64 | arm64)
    GR_ASSET=goreleaser_Linux_arm64.tar.gz
    GR_SHA=c2186d626995175f51927d895e2a596dd2cf9da3be076349a39a20e7e0562b1b
    CS_ASSET=cosign-linux-arm64
    CS_SHA=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
    GL_ASSET=gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz
    GL_SHA=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
    TV_ASSET=trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz
    TV_SHA=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    CR_ASSET=go-containerregistry_Linux_arm64.tar.gz
    CR_SHA=898c0cff975f898a33e8c4580bdafb0e7c02c7faa33374e946762f97c4ab7110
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
      install -m 0755 "$tmp/goreleaser" "$BINDIR"/goreleaser
      ;;
    cosign)
      fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/$CS_ASSET" "$CS_ASSET" "$CS_SHA"
      install -m 0755 "$tmp/$CS_ASSET" "$BINDIR"/cosign
      ;;
    gitleaks)
      fetch "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/$GL_ASSET" "$GL_ASSET" "$GL_SHA"
      tar -xzf "$tmp/$GL_ASSET" -C "$tmp" gitleaks
      install -m 0755 "$tmp/gitleaks" "$BINDIR"/gitleaks
      ;;
    trivy)
      fetch "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/$TV_ASSET" "$TV_ASSET" "$TV_SHA"
      tar -xzf "$tmp/$TV_ASSET" -C "$tmp" trivy
      install -m 0755 "$tmp/trivy" "$BINDIR"/trivy
      ;;
    crane)
      fetch "https://github.com/google/go-containerregistry/releases/download/$CRANE_VERSION/$CR_ASSET" "$CR_ASSET" "$CR_SHA"
      tar -xzf "$tmp/$CR_ASSET" -C "$tmp" crane
      install -m 0755 "$tmp/crane" "$BINDIR"/crane
      ;;
    *) echo "unknown tool $tool" >&2; exit 1 ;;
  esac
done
