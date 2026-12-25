# receptord developer entry points.
#
# The host (macOS) has no Rust or BPF toolchain. Every target below that
# generates protobuf code or runs tests executes inside the dev container built
# from deploy/dev/Dockerfile, with this worktree mounted at /src. The BPF
# objects are the exception: `make ebpf` and `make ebpf-verify` build them in
# the bpf stages of deploy/images/receptord.Dockerfile (see below).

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

BPFOBJ_DIR := internal/bpfobj

# The one build path of the BPF objects: stages bpf-toolchain, bpf and
# bpf-object of the receptord image Dockerfile, which are pinned to linux/arm64
# so every build host produces the same bytes. $(call bpf_object,FEATURES,DIR)
# writes receptord.bpf.o, built with the cargo features FEATURES, into DIR.
BPF_DOCKERFILE := deploy/images/receptord.Dockerfile
EBPF_BUILD_DIR := .ebpf-build
bpf_object = $(DOCKER) buildx build -f $(BPF_DOCKERFILE) --target bpf-object \
	--build-arg BPF_FEATURES=$(1) --output type=local,dest=$(2) .

PROTO_FILES := $(shell find proto -name '*.proto' 2>/dev/null)

.PHONY: dev-image ensure-image ebpf ebpf-dev ebpf-verify proto test test-priv build images image-certgen images-buildx e2e bench matrix shell

## dev-image: (re)build the dev container image.
dev-image:
	$(DOCKER) buildx build --load \
		-f deploy/dev/Dockerfile \
		--build-arg RUST_NIGHTLY=$(RUST_NIGHTLY) \
		-t $(IMAGE) \
		deploy/dev

# Build the image only when it is missing, so `make test` works on a fresh clone.
# After editing the Dockerfile or the pinned nightly, run `make dev-image`.
ensure-image:
	@$(DOCKER) image inspect $(IMAGE) >/dev/null 2>&1 || $(MAKE) dev-image

## ebpf: build the two committed BPF objects, without and with the gate
## feature, and copy them to internal/bpfobj (they are committed so Go needs no
## Rust). Both come from the one canonical build path, the arm64 bpf stages of
## deploy/images/receptord.Dockerfile, the same as the receptord image and
## `make ebpf-verify`, so the bytes are the same on any build host. On an amd64
## host that stage runs under QEMU emulation (binfmt) and a cold build takes
## several times longer than on arm64. The docker layer cache keeps a rebuild
## with unchanged bpf/ sources fast; there is no incremental cargo cache, use
## `make ebpf-dev` for compile feedback while editing.
ebpf:
	rm -rf $(EBPF_BUILD_DIR)
	$(call bpf_object,,$(EBPF_BUILD_DIR)/prod)
	$(call bpf_object,gate,$(EBPF_BUILD_DIR)/gate)
	cp $(EBPF_BUILD_DIR)/prod/receptord.bpf.o $(BPFOBJ_DIR)/receptord.bpf.o
	cp $(EBPF_BUILD_DIR)/gate/receptord.bpf.o $(BPFOBJ_DIR)/receptord-gate.bpf.o

## ebpf-dev: NOT canonical. Compile the BPF crate, without and with the gate
## feature, in the dev container, for fast incremental compile errors while
## editing (the cargo target directory is a named volume). It writes nothing to
## internal/bpfobj: the dev container's toolchain path and host triple differ
## from the canonical build's on a non-arm64 host, so those bytes must never be
## committed. Run `make ebpf` for the objects.
ebpf-dev: ensure-image
	$(DEV_RUN) sh -ec '\
		cd bpf; \
		cargo build --release -p receptord-ebpf; \
		cargo build --release -p receptord-ebpf --features gate'

## ebpf-verify: build the production BPF object with the same Docker build as
## `make ebpf` (and so the receptord image) and fail unless it is byte for byte
## internal/bpfobj/receptord.bpf.o. Not a dependency of any other target.
## The object lands in .ebpf-build/verify (git-ignored), overwritten on every run.
ebpf-verify:
	@rm -rf $(EBPF_BUILD_DIR)/verify && \
	$(call bpf_object,,$(EBPF_BUILD_DIR)/verify) && \
	if cmp $(EBPF_BUILD_DIR)/verify/receptord.bpf.o $(BPFOBJ_DIR)/receptord.bpf.o; then \
		echo "ebpf-verify: the Docker-built object equals $(BPFOBJ_DIR)/receptord.bpf.o"; \
	else \
		echo "ebpf-verify: the Docker-built object differs from $(BPFOBJ_DIR)/receptord.bpf.o; run make ebpf" >&2; \
		exit 1; \
	fi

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

## test: unprivileged `go test ./...` and the host unit tests of the BPF-side
## logic crate (bpf/receptord-logic) inside the container. cargo runs from
## /src, not bpf/, so bpf/.cargo/config.toml (the bpfel target and build-std)
## does not apply; --target is the container's own triple.
test: ensure-image
	$(DEV_RUN) sh -ec '\
		go test -count=1 ./...; \
		cargo test --manifest-path bpf/Cargo.toml -p receptord-logic \
			--target "$$(rustc -vV | sed -n "s/^host: //p")"'

## test-priv: `go test -tags privileged ./...` as root with BPF access.
## -p 1: the privileged tests check that no gate_ program is left loaded,
## which is kernel-wide, so test binaries must not run concurrently.
test-priv: ensure-image
	$(PRIV_RUN) go test -count=1 -p 1 -tags privileged ./...

## build: build every command under cmd/ as a static linux binary into bin/
## (inside the dev container, so for the Colima VM's architecture).
build: ensure-image
	$(DEV_RUN) sh -ec 'mkdir -p bin; CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...'

## images: build the container images on the local docker daemon, for its
## architecture. VERSION is stamped into the binary.
VERSION ?= dev
images:
	$(DOCKER) buildx build --load -f deploy/images/receptord.Dockerfile \
		--build-arg VERSION=$(VERSION) -t receptord:dev .
	$(DOCKER) buildx build --load -f deploy/images/nucleusd.Dockerfile \
		--build-arg VERSION=$(VERSION) -t nucleusd:dev .

## image-certgen: optional helper image for static-Secret deployments
## (deploy/k8s/base/certgen.yaml); superseded by CSR auto-rotation.
image-certgen:
	$(DOCKER) buildx build --load -f deploy/images/certgen.Dockerfile \
		--build-arg VERSION=$(VERSION) -t autonoma-certgen:dev .

## images-buildx: build multi-arch container images with docker buildx.
## Set REGISTRY=<registry/prefix>, VERSION=<tag>, PLATFORMS=<os/arch,...>, and
## PUSH=1 to push the multi-arch manifests (PUSH=0 leaves outputs in the buildx
## cache without --load, since --load does not support multi-platform builds).
REGISTRY         ?=
PLATFORMS        ?= linux/amd64,linux/arm64
PUSH             ?= 0
IMAGE_PREFIX     := $(if $(REGISTRY),$(patsubst %/,%,$(REGISTRY))/)
BUILDX_PUSH_FLAG := $(if $(filter 1,$(PUSH)),--push,)
images-buildx:
	$(DOCKER) buildx build --platform $(PLATFORMS) $(BUILDX_PUSH_FLAG) \
		-f deploy/images/receptord.Dockerfile \
		--build-arg VERSION=$(VERSION) -t $(IMAGE_PREFIX)receptord:$(VERSION) .
	$(DOCKER) buildx build --platform $(PLATFORMS) $(BUILDX_PUSH_FLAG) \
		-f deploy/images/nucleusd.Dockerfile \
		--build-arg VERSION=$(VERSION) -t $(IMAGE_PREFIX)nucleusd:$(VERSION) .

## e2e: the k3d end-to-end test of receptord and nucleusd (SRS AC-2 and AC-5).
## It creates and deletes a k3d cluster, so it is never a dependency of another
## target. E2E_KEEP=1 keeps the cluster; see docs/mvp-e2e-results.md and the
## header of scripts/e2e-k3d.sh. Needs docker, k3d, kubectl and jq on the host.
e2e: ensure-image
	E2E_DEV_IMAGE=$(IMAGE) scripts/e2e-k3d.sh

## bench: the k3d zero-impact benchmark of receptord (SRS AC-4): fortio against
## nginx with receptord OFF and ON, p99 delta and receptord's CPU and RSS. It
## reuses the cluster autonoma-e2e (E2E_KEEP=1 make e2e) or creates it, runs for
## about 20 minutes, and is never a dependency of another target. Knobs are the
## BENCH_* variables; see docs/mvp-e2e-results.md and scripts/bench-k3d.sh.
bench: ensure-image
	BENCH_DEV_IMAGE=$(IMAGE) scripts/bench-k3d.sh

## matrix: run the privileged tests on the required Phase-0 kernels (Colima
## 6.8 arm64, Lima 5.15 x86_64 and 6.1 x86_64) and print one row per kernel,
## arch and test. The arm64 Lima rows are informational: set MATRIX_INFO_VMS
## (see scripts/matrix.sh). Needs limactl on the host.
matrix: ensure-image
	DOCKER=$(DOCKER) IMAGE=$(IMAGE) scripts/matrix.sh

## shell: interactive shell in the dev container.
shell: ensure-image
	$(DOCKER) run $(RUN_FLAGS) -it $(IMAGE) bash
