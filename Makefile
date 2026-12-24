# receptord developer entry points.
#
# The host (macOS) has no Rust or BPF toolchain. Every target below that
# compiles BPF, generates protobuf code, or runs tests executes inside the dev
# container built from deploy/dev/Dockerfile, with this worktree mounted at /src.

DOCKER    ?= docker
IMAGE     ?= receptord-dev:latest
GO_MODULE := github.com/ardikabs/projectautonoma

# bpf/rust-toolchain.toml is the single source of truth for the pinned nightly.
TOOLCHAIN_FILE := bpf/rust-toolchain.toml
RUST_NIGHTLY   := $(shell sed -n 's/^channel *= *"\(.*\)"/\1/p' $(TOOLCHAIN_FILE))

# Named volumes keep the Go module/build caches and the cargo registry/target
# directory warm across runs. GOCACHE and CARGO_TARGET_DIR are set in the image.
CACHE_VOLUMES := \
	-v receptord-go-mod:/go/pkg/mod \
	-v receptord-go-build:/cache/go-build \
	-v receptord-cargo-registry:/usr/local/cargo/registry \
	-v receptord-cargo-target:/cache/cargo-target

RUN_FLAGS := --rm -v $(CURDIR):/src -w /src $(CACHE_VOLUMES)
DEV_RUN   := $(DOCKER) run $(RUN_FLAGS) $(IMAGE)

# Privileged tests load BPF programs and read the host's BTF and cgroup tree.
# --privileged exposes /sys/kernel/btf and /sys/fs/cgroup; --cgroupns=host makes
# the latter the host hierarchy rather than the container's own namespace.
PRIV_RUN := $(DOCKER) run $(RUN_FLAGS) --privileged --cgroupns=host $(IMAGE)

BPF_RELEASE_DIR := /cache/cargo-target/bpfel-unknown-none/release
BPFOBJ_DIR      := internal/bpfobj

PROTO_FILES := $(shell find proto -name '*.proto' 2>/dev/null)

.PHONY: dev-image ensure-image ebpf proto test test-priv matrix shell

## dev-image: (re)build the dev container image.
dev-image:
	$(DOCKER) build \
		-f deploy/dev/Dockerfile \
		--build-arg RUST_NIGHTLY=$(RUST_NIGHTLY) \
		-t $(IMAGE) \
		deploy/dev

# Build the image only when it is missing, so `make test` works on a fresh clone.
# After editing the Dockerfile or the pinned nightly, run `make dev-image`.
ensure-image:
	@$(DOCKER) image inspect $(IMAGE) >/dev/null 2>&1 || $(MAKE) dev-image

## ebpf: build the BPF crate without and with the gate feature, and copy both
## objects into internal/bpfobj (they are committed so Go needs no Rust).
ebpf: ensure-image
	$(DEV_RUN) sh -ec '\
		cd bpf; \
		cargo build --release; \
		cp $(BPF_RELEASE_DIR)/receptord-ebpf /src/$(BPFOBJ_DIR)/receptord.bpf.o; \
		cargo build --release --features gate; \
		cp $(BPF_RELEASE_DIR)/receptord-ebpf /src/$(BPFOBJ_DIR)/receptord-gate.bpf.o'

## proto: generate Go code for every .proto under proto/ into api/.
proto: ensure-image
ifeq ($(strip $(PROTO_FILES)),)
	@echo "no .proto files under proto/, nothing to generate"
else
	$(DEV_RUN) protoc -I proto \
		--go_out=. --go_opt=module=$(GO_MODULE) \
		--go-grpc_out=. --go-grpc_opt=module=$(GO_MODULE) \
		$(PROTO_FILES)
endif

## test: unprivileged `go test ./...` inside the container.
test: ensure-image
	$(DEV_RUN) go test -count=1 ./...

## test-priv: `go test -tags privileged ./...` as root with BPF access.
## -p 1: the privileged tests check that no gate_ program is left loaded,
## which is kernel-wide, so test binaries must not run concurrently.
test-priv: ensure-image
	$(PRIV_RUN) go test -count=1 -p 1 -tags privileged ./...

## matrix: run the privileged tests on the required Phase-0 kernels (Colima
## 6.8 arm64, Lima 5.15 x86_64 and 6.1 x86_64) and print one row per kernel,
## arch and test. The arm64 Lima rows are informational: set MATRIX_INFO_VMS
## (see scripts/matrix.sh). Needs limactl on the host.
matrix: ensure-image
	DOCKER=$(DOCKER) IMAGE=$(IMAGE) scripts/matrix.sh

## shell: interactive shell in the dev container.
shell: ensure-image
	$(DOCKER) run $(RUN_FLAGS) -it $(IMAGE) bash
