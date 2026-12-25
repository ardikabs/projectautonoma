# syntax=docker/dockerfile:1
# check=skip=FromPlatformFlagConstDisallowed
#
# receptord image. Build from the repository root:
#   docker build -f deploy/images/receptord.Dockerfile -t receptord:dev .
#
# The BPF object is built here from bpf/ (stage bpf) and embedded in place of
# the committed internal/bpfobj/receptord.bpf.o. The committed object stays,
# so Go builds and tests outside Docker need no Rust toolchain.
#   --build-arg BPF_VERIFY=1   fail unless the object built here is byte for
#                              byte the committed one (`make ebpf-verify` runs
#                              the same comparison on its own)
#   --build-arg BPF_FEATURES=  cargo features of receptord-ebpf; `make ebpf`
#                              builds the committed internal/bpfobj/receptord.bpf.o
#                              with none and receptord-gate.bpf.o with `gate`,
#                              through stage bpf-object, so this stage is the
#                              one build path of the committed objects, the
#                              image and `make ebpf-verify`
#
# The BPF stages are pinned to linux/arm64, on every build host. The object is
# architecture-neutral, but the rustup toolchain path (it contains the host
# triple, such as nightly-2026-12-24-aarch64-unknown-linux-gnu) lands in its
# debug info and cargo's -C metadata hash (it includes the host triple on
# nightly) in its symbol names, so the bytes depend on the toolchain's
# architecture. One architecture, one set of bytes. On an amd64 host the stage
# runs under QEMU user-mode emulation (binfmt_misc; Docker Desktop has it,
# elsewhere `docker run --privileged --rm tonistiigi/binfmt --install arm64`),
# several times slower than native: expect minutes, not seconds, for a cold
# build. The Go stage runs on the build host's platform and cross-compiles to
# the target one, so a multi-arch image build needs no emulation beyond that.
# (The check= directive above silences the build linter's complaint about a
# constant --platform: the constant is the point.)

# The BPF toolchain: ubuntu, the nightly pinned in bpf/rust-toolchain.toml with
# rust-src, the bpf-linker release, and fixed paths (/src, CARGO_HOME,
# RUSTUP_HOME, CARGO_TARGET_DIR). The paths matter: the object's debug info and
# BTF carry them. ubuntu:24.04 is pinned by the digest of its multi-arch index
# on 2026-12-25. Bump it deliberately with
#   docker buildx imagetools inspect ubuntu:24.04
FROM --platform=linux/arm64 ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS bpf-toolchain
ARG BPF_LINKER_VERSION=0.13.0
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl zstd \
 && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    CARGO_TARGET_DIR=/cache/cargo-target \
    PATH=/usr/local/cargo/bin:$PATH
COPY bpf/rust-toolchain.toml /tmp/rust-toolchain.toml
RUN set -eux; \
    nightly=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' /tmp/rust-toolchain.toml); \
    test -n "${nightly}"; \
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none; \
    rustup toolchain install "${nightly}" --profile minimal --component rust-src; \
    rustup default "${nightly}"
RUN set -eux; \
    test "$(uname -m)" = aarch64; \
    curl -fsSL -o /tmp/bpf-linker.tar.zst \
        "https://github.com/aya-rs/bpf-linker/releases/download/v${BPF_LINKER_VERSION}/bpf-linker-aarch64-unknown-linux-musl.tar.zst"; \
    tar --zstd -xpf /tmp/bpf-linker.tar.zst -C /usr/local/bin; \
    rm /tmp/bpf-linker.tar.zst; \
    bpf-linker --version

# The object for the cargo features in BPF_FEATURES: the production object
# with none, the gate object (`make ebpf`, committed as receptord-gate.bpf.o)
# with `gate`.
FROM bpf-toolchain AS bpf
WORKDIR /src
COPY bpf bpf
ARG BPF_FEATURES=
# The registry is cached across builds; the target directory is not, so a
# stale artifact can never end up in the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    set -eu; \
    cd bpf; \
    cargo build --release --locked -p receptord-ebpf ${BPF_FEATURES:+--features "${BPF_FEATURES}"}; \
    mkdir -p /out; \
    cp /cache/cargo-target/bpfel-unknown-none/release/receptord-ebpf /out/receptord.bpf.o

# Only the object, for `docker build --target bpf-object --output ...`
# (`make ebpf`, `make ebpf-verify`).
FROM scratch AS bpf-object
COPY --from=bpf /out/receptord.bpf.o /receptord.bpf.o

# golang:1.26.11 is pinned by the digest of its multi-arch index on
# 2026-12-25. Bump it (with nucleusd.Dockerfile) deliberately with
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
# The object built in stage bpf replaces the committed one. BPF_VERIFY=1 first
# requires the two to be the same bytes.
ARG BPF_VERIFY=0
COPY --from=bpf /out/receptord.bpf.o /built/receptord.bpf.o
RUN set -eu; \
    if [ "${BPF_VERIFY}" = 1 ]; then \
        cmp /built/receptord.bpf.o internal/bpfobj/receptord.bpf.o \
            || { echo "BPF_VERIFY: the object built from bpf/ differs from internal/bpfobj/receptord.bpf.o; run make ebpf" >&2; exit 1; }; \
    fi; \
    cp /built/receptord.bpf.o internal/bpfobj/receptord.bpf.o
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/receptord ./cmd/receptord

# distroless publishes no versioned tags, so the runtime is pinned by the
# digest of the multi-arch index (linux/amd64 and linux/arm64) that
# :latest resolved to on 2026-12-25. Bump it deliberately with
#   docker buildx imagetools inspect gcr.io/distroless/static-debian12:latest
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /out/receptord /receptord
# Loading BPF needs CAP_BPF and CAP_PERFMON, which the pod grants to UID 0
# (deploy manifests drop every other capability).
USER 0
ENTRYPOINT ["/receptord"]
