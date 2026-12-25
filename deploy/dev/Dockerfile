# syntax=docker/dockerfile:1
#
# receptord dev container. Every privileged test, the host tests of the BPF
# logic crate and `make ebpf-dev` run here; the host (macOS) never gets a Rust
# or BPF toolchain. The committed BPF objects are NOT built here: `make ebpf`
# builds them in the arm64 bpf stages of deploy/images/receptord.Dockerfile, so
# they are the same bytes on every host.
#
# RUST_NIGHTLY has no default: the Makefile passes it from bpf/rust-toolchain.toml
# so that file stays the single source of truth for the pinned nightly.
FROM ubuntu:24.04

ARG TARGETARCH
ARG GO_VERSION=1.26.11
ARG RUST_NIGHTLY
ARG BPF_LINKER_VERSION=0.13.0
ARG BPFTOOL_VERSION=7.8.1

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        build-essential ca-certificates clang curl git llvm lld make \
        protobuf-compiler xz-utils zstd \
 && rm -rf /var/lib/apt/lists/*

# Go: official tarball for the image architecture (amd64 or arm64).
RUN set -eux; \
    case "${TARGETARCH}" in amd64|arm64) ;; *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; esac; \
    tarball="go${GO_VERSION}.linux-${TARGETARCH}.tar.gz"; \
    curl -fsSL -o "/tmp/${tarball}" "https://dl.google.com/go/${tarball}"; \
    echo "$(curl -fsSL "https://dl.google.com/go/${tarball}.sha256")  /tmp/${tarball}" | sha256sum -c -; \
    tar -C /usr/local -xzf "/tmp/${tarball}"; \
    rm "/tmp/${tarball}"

ENV GOROOT=/usr/local/go \
    GOPATH=/go \
    GOCACHE=/cache/go-build \
    GOFLAGS=-buildvcs=false \
    GOTOOLCHAIN=local \
    PATH=/usr/local/go/bin:/go/bin:/usr/local/cargo/bin:$PATH

# Rust: rustup with the pinned nightly plus rust-src (needed by build-std for
# the tier-3 bpfel-unknown-none target).
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    CARGO_TARGET_DIR=/cache/cargo-target

RUN set -eux; \
    test -n "${RUST_NIGHTLY}" || { echo "RUST_NIGHTLY build arg is required" >&2; exit 1; }; \
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none; \
    rustup toolchain install "${RUST_NIGHTLY}" --profile minimal --component rust-src; \
    rustup default "${RUST_NIGHTLY}"

# bpf-linker: prebuilt static release binary, as recommended by its README
# (plain `cargo install` is discouraged because it needs a matching LLVM).
RUN set -eux; \
    case "${TARGETARCH}" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; esac; \
    curl -fsSL -o /tmp/bpf-linker.tar.zst \
        "https://github.com/aya-rs/bpf-linker/releases/download/v${BPF_LINKER_VERSION}/bpf-linker-${arch}-unknown-linux-musl.tar.zst"; \
    tar --zstd -xpf /tmp/bpf-linker.tar.zst -C /usr/local/bin; \
    rm /tmp/bpf-linker.tar.zst; \
    bpf-linker --version

# bpftool: static binary from the libbpf/bpftool GitHub releases.
RUN set -eux; \
    tarball="bpftool-v${BPFTOOL_VERSION}-${TARGETARCH}.tar.gz"; \
    base="https://github.com/libbpf/bpftool/releases/download/v${BPFTOOL_VERSION}"; \
    curl -fsSL -o "/tmp/${tarball}" "${base}/${tarball}"; \
    curl -fsSL -o "/tmp/${tarball}.sha256sum" "${base}/${tarball}.sha256sum"; \
    (cd /tmp && sha256sum -c "${tarball}.sha256sum"); \
    tar -C /usr/local/bin -xzf "/tmp/${tarball}"; \
    chmod +x /usr/local/bin/bpftool; \
    rm "/tmp/${tarball}" "/tmp/${tarball}.sha256sum"; \
    bpftool --version

# protoc plugins for the autonoma.v1 wire contract.
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@latest \
 && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest \
 && go clean -cache -modcache

WORKDIR /src
