# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Tessarac

# acog helper image: `acog proxy` as a pod sidecar, or `acog token` / `acog exec`
# in a job. Static binary on distroless, non-root.
#
#   docker build -t acog:dev .
#   docker run --rm acog:dev --version

# The builder runs on the build machine's platform and cross-compiles for the
# target, so a multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false GOWORK=off
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w \
        -X github.com/Tessarac-LLC/acog-cli/internal/cli.Version=${VERSION} \
        -X github.com/Tessarac-LLC/acog-cli/internal/cli.Commit=${COMMIT} \
        -X github.com/Tessarac-LLC/acog-cli/internal/cli.Date=${BUILD_DATE}" \
      -o /out/acog ./cmd/acog

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG VERSION=dev
LABEL org.opencontainers.image.title="acog" \
      org.opencontainers.image.description="Keyless credential helper and local proxy for the ACOG gateway" \
      org.opencontainers.image.url="https://tessarac.com" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.vendor="Tessarac" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Tessarac-LLC/acog-cli"

COPY --from=build /out/acog /usr/local/bin/acog
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/doc/acog/
# Config, cache and secrets live under the non-root user's home; mount a volume
# there (or set ACOG_CONFIG_DIR / ACOG_STATE_DIR) to keep them.
# The variable selects WHERE secrets are kept (owner-only files: a container has
# no OS keychain); it holds no secret itself.
# hadolint ignore=DL3064
ENV ACOG_SECRET_STORE=file
# distroless "nonroot"
USER 65532:65532
WORKDIR /home/nonroot
ENTRYPOINT ["/usr/local/bin/acog"]
CMD ["--help"]
