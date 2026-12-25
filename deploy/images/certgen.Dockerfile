# syntax=docker/dockerfile:1
#
# autonoma-certgen image. Build from the repository root:
#   docker build -f deploy/images/certgen.Dockerfile -t autonoma-certgen:dev .
#
# The Go build runs on the build host's platform and cross-compiles to the
# target one, so a multi-arch build needs no emulation.

# golang:1.26.11 is pinned by the digest of its multi-arch index on
# 2026-12-25, the same as in nucleusd.Dockerfile and receptord.Dockerfile.
# Bump all three deliberately with
#   docker buildx imagetools inspect golang:1.26.11
FROM --platform=$BUILDPLATFORM golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/certgen cmd/certgen
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/certgen ./cmd/certgen

# The same pinned distroless digest as the nucleusd and receptord images: the
# multi-arch index (linux/amd64 and linux/arm64) that :latest resolved to on
# 2026-12-25. Bump all images together with
#   docker buildx imagetools inspect gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /out/certgen /certgen
# certgen only talks to the Kubernetes API and writes nothing to disk, so it
# runs as the distroless nonroot user (UID 65532).
USER 65532
ENTRYPOINT ["/certgen"]
