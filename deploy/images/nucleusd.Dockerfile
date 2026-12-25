# syntax=docker/dockerfile:1
#
# nucleusd image. Build from the repository root:
#   docker build -f deploy/images/nucleusd.Dockerfile -t nucleusd:dev .
#
# The Go build runs on the build host's platform and cross-compiles to the
# target one, so a multi-arch build needs no emulation.

# golang:1.26.11 is pinned by the digest of its multi-arch index on
# 2026-12-25, the same as in receptord.Dockerfile. Bump both deliberately with
#   docker buildx imagetools inspect golang:1.26.11
FROM --platform=$BUILDPLATFORM golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY api api
COPY cmd cmd
COPY internal internal
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/nucleusd ./cmd/nucleusd

# The same pinned distroless digest as the receptord image: the multi-arch
# index (linux/amd64 and linux/arm64) that :latest resolved to on 2026-12-25.
# Bump both images together with
#   docker buildx imagetools inspect gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /out/nucleusd /nucleusd
# nucleusd only listens on sockets above 1024 and writes to --data-dir when set,
# so it runs as the distroless nonroot user.
USER 65532
EXPOSE 7443 8080
ENTRYPOINT ["/nucleusd"]
