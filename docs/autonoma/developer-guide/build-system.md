# Build system

You do not need Go, Rust, or BPF tools installed on the host. The `Makefile`
runs all builds and tests inside Docker using two images:

- The dev container (`deploy/dev/Dockerfile`, tagged `receptord-dev:latest`)
  runs unit tests, privileged tests, protobuf generation, `make build`,
  `make ebpf-dev`, and matrix binary cross-compilation with the repository
  mounted at `/src`.
- The BPF stages of `deploy/images/receptord.Dockerfile` compile the canonical
  `.bpf.o` files.

## Make targets

| Target | What it does |
| --- | --- |
| `dev-image` | Builds `receptord-dev:latest` from `deploy/dev/Dockerfile`, passing `RUST_NIGHTLY` read from `bpf/rust-toolchain.toml`. Re-run after editing the Dockerfile or the pinned nightly. |
| `ensure-image` | Builds `receptord-dev:latest` only if missing. Every dev-container target depends on it. |
| `ebpf` | Builds both BPF objects via the canonical Docker stages (default production features and `--features gate`), writing `.ebpf-build/prod` and `.ebpf-build/gate` and copying them to `internal/bpfobj/receptord.bpf.o` and `internal/bpfobj/receptord-gate.bpf.o`. |
| `ebpf-dev` | Non-canonical incremental compile (`cargo build --release -p receptord-ebpf`, with and without `--features gate`) inside the dev container for fast compiler feedback. Writes nothing to `internal/bpfobj/`. |
| `ebpf-verify` | Rebuilds the production object through the canonical Docker build into `.ebpf-build/verify` and fails unless it matches `internal/bpfobj/receptord.bpf.o` byte for byte. |
| `proto` | Runs `protoc` with `protoc-gen-go` and `protoc-gen-go-grpc` in the dev container for every `.proto` under `proto/`, writing generated Go files into `api/`. |
| `test` | Runs `go test -count=1 ./...` and `cargo test --manifest-path bpf/Cargo.toml -p receptord-logic --target <host triple>` inside the dev container. |
| `test-priv` | Runs `go test -count=1 -p 1 -tags privileged ./...` in a `--privileged --cgroupns=host` dev container. |
| `build` | Runs `CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...` in the dev container, producing static Linux binaries for `receptord`, `nucleusd`, `certgen`, and `receptorctl` matching the Docker VM's architecture. |
| `images` | Builds `receptord:dev`, `nucleusd:dev`, and `autonoma-certgen:dev` for the local Docker daemon's architecture, passing `--build-arg VERSION=$(VERSION)` (default `dev`). |
| `e2e` | Runs `scripts/e2e-k3d.sh` with `E2E_DEV_IMAGE=$(IMAGE)`. Creates and tears down a k3d cluster unless `E2E_KEEP=1` is set. |
| `bench` | Runs `scripts/bench-k3d.sh` with `BENCH_DEV_IMAGE=$(IMAGE)` (takes about 20 minutes). |
| `matrix` | Runs `scripts/matrix.sh` with `DOCKER` and `IMAGE`. Requires `limactl` on the host. |
| `shell` | Opens an interactive bash shell inside the dev container. |

Overridable Make variables are `DOCKER` (default `docker`), `IMAGE` (default
`receptord-dev:latest`), and `VERSION` (default `dev`). Dev-container targets
mount four named volumes so caches persist across runs: `receptord-go-mod`,
`receptord-go-build`, `receptord-cargo-registry`, and `receptord-cargo-target`.

## The canonical BPF build

`make ebpf`, `make ebpf-verify`, and `make images` all share the exact same BPF
compilation pipeline: stages `bpf-toolchain`, `bpf`, and `bpf-object` in
`deploy/images/receptord.Dockerfile`.

### Pinned to `linux/arm64` on every host

Even though the compiled BPF bytecode is architecture-neutral, two host-specific
details leak into the ELF bytes: the rustup toolchain path (which includes the
host triple such as `nightly-2026-12-24-aarch64-unknown-linux-gnu`) appears in
debug info, and Cargo's `-C metadata` hash on nightly includes the host triple
and lands in symbol names. Pinning the BPF stages to `linux/arm64` keeps the
output deterministic across build hosts. On an amd64 machine, Docker executes
those stages through QEMU user-mode emulation via `binfmt_misc`. Docker Desktop
includes `binfmt_misc` by default; on Linux hosts without it, install it with
`docker run --privileged --rm tonistiigi/binfmt --install arm64`. Expect cold
emulated builds to run several times slower than native arm64.

### Pinned toolchain inputs and flags

The `bpf-toolchain` stage pins `ubuntu:24.04` by digest, reads the Rust nightly
from `bpf/rust-toolchain.toml` (`nightly-2026-12-24`) with `rust-src`, installs
`bpf-linker` 0.13.0 (`BPF_LINKER_VERSION`), and uses fixed paths (`/src`,
`CARGO_HOME`, `RUSTUP_HOME`, `CARGO_TARGET_DIR`) because debug info and BTF
embed those paths.

The `bpf` stage runs `cargo build --release --locked -p receptord-ebpf` (adding
`--features "$BPF_FEATURES"` when set). `bpf/.cargo/config.toml` sets the
`bpfel-unknown-none` target, `build-std = ["core"]`, and four rustflags:
`-C debuginfo=2`, `-C link-arg=--btf`,
`-C link-arg=--disable-expand-memcpy-in-order`, and
`--cfg bpf_target_arch="aarch64"`. Fixing `bpf_target_arch` overrides Aya's
default host-triple cfg, which only affects `pt_regs` bindings that no program
here uses. The release profile in `bpf/Cargo.toml` sets `opt-level = 3`,
`debug = 2`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, and
`overflow-checks = false`.

During `make images`, the `receptord` Go build stage copies the freshly built
BPF object over `internal/bpfobj/receptord.bpf.o` before compiling Go, so an
image never embeds a stale object. Passing `--build-arg BPF_VERIFY=1` checks
that the fresh object matches the committed one first and fails with
`BPF_VERIFY: the object built from bpf/ differs from internal/bpfobj/receptord.bpf.o; run make ebpf`
if they drift.

## Committed objects

`internal/bpfobj/receptord.bpf.o` (production sensors) and
`internal/bpfobj/receptord-gate.bpf.o` (Phase-0 gate probes) are committed to
git and embedded via `go:embed` in `internal/bpfobj/embed.go`. That lets Go
builds and unit tests run without a Rust toolchain. After editing anything
under `bpf/`:

```
make ebpf
make ebpf-verify      # optional: verifies the committed bytes match bpf/
make test test-priv
```

Stage both rebuilt `.bpf.o` files alongside your Rust changes. On success,
`make ebpf-verify` prints
`ebpf-verify: the Docker-built object equals internal/bpfobj/receptord.bpf.o`.
On drift it exits non-zero and tells you to run `make ebpf`. It verifies only
the production object, not the gate object.

We have verified byte-for-byte reproducibility on an arm64 build host. On an
amd64 host, Docker runs the same arm64 stage under QEMU emulation, so the bytes
should match, though we have not tested an amd64 build host yet.

## Fast iteration with `ebpf-dev`

`make ebpf-dev` builds the BPF crate inside the dev container using the
persistent `receptord-cargo-target` volume for fast incremental rebuilds. On
non-arm64 hosts its output bytes differ from the canonical build because of the
different toolchain path and host triple, so it never writes to
`internal/bpfobj/`. Use `make ebpf-dev` while fixing compile errors, then run
`make ebpf` to update the committed objects.

## The dev image

`deploy/dev/Dockerfile` starts from `ubuntu:24.04` (not digest-pinned) and
installs Go 1.26.11 (checksum-verified), the `RUST_NIGHTLY` passed by the
Makefile, `bpf-linker` 0.13.0, `bpftool` 7.8.1 (checksum-verified), `protoc`
with `protoc-gen-go@latest` and `protoc-gen-go-grpc@latest`, plus `clang`,
`llvm`, and `lld`. It sets `GOTOOLCHAIN=local`, `GOFLAGS=-buildvcs=false`,
`GOCACHE=/cache/go-build`, and `CARGO_TARGET_DIR=/cache/cargo-target`.

## Runtime images

All three runtime images compile Go on `$BUILDPLATFORM` using a digest-pinned
`golang:1.26.11` stage with `-ldflags "-s -w -X main.version=$VERSION"` and
cross-compile into a digest-pinned `gcr.io/distroless/static-debian12` base:

- `receptord:dev` (`deploy/images/receptord.Dockerfile`): runs the BPF stages,
  embeds the built object, runs as `USER 0` (capabilities are restricted by the
  DaemonSet manifest), entrypoint `/receptord`.
- `nucleusd:dev` (`deploy/images/nucleusd.Dockerfile`): Go build only, runs as
  `USER 65532`, exposes `7443` and `8080`, entrypoint `/nucleusd`.
- `autonoma-certgen:dev` (`deploy/images/certgen.Dockerfile`): Go build of
  `./cmd/certgen` only, runs as `USER 65532`, entrypoint `/certgen`.

`make images` requires network access to download Go modules, the Rust nightly,
and `bpf-linker` on a cold cache.

## CI

There is no CI workflow (`.github/workflows/ci.yml`) in the repository yet. A
GitHub Actions pipeline covering unit tests, proto and BPF drift checks, image
builds, and privileged tests is outlined in the
[hardening plan](../../superpowers/plans/2026-12-25-hardening.md) (Task 6),
alongside a `proto-check` make target that has not been added yet.
