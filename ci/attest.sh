#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# Used by goreleaser's `signs` (see .goreleaser.yaml): write a SLSA v1
# provenance attestation for one release file, signed keylessly with this
# workflow's GitHub OIDC identity.
#   ci/attest.sh <artifact> <output bundle>
set -eu
artifact="$1"
out="$2"
predicate="$(mktemp)"
trap 'rm -f "$predicate"' EXIT
slsapredicate > "$predicate"
cosign attest-blob --yes --type slsaprovenance1 --predicate "$predicate" --bundle "$out" "$artifact"
