# Repository layout

Go module: `github.com/ardikabs/projectautonoma`.

```
AGENTS.md                 project rules, engineering principles, and BPF guardrails
CLAUDE.md                 pointer to AGENTS.md
Makefile                  developer entry points; see build-system.md
api/autonoma/v1/          generated Go wire code (make proto) and its contract test
bpf/                      Rust workspace for the kernel side (pinned nightly in bpf/rust-toolchain.toml)
  .cargo/config.toml      bpfel-unknown-none target, build-std, bpf-linker flags, bpf_target_arch cfg
  receptord-ebpf/         BPF object crate
    src/main.rs           #![no_std] entry; selects sensors or gate probes via cargo feature
    src/abi.rs            map key/value structs with compile-time layout assertions
    src/layout.rs         FieldLoc, KernelLayout, ReceptorConfig, GateObservation
    src/maps.rs           eight BPF maps and the RECEPTOR_CONFIG .rodata global
    src/kread.rs          readers for kernel struct fields at injected offsets
    src/sensors/          production programs: mod.rs, common.rs, tcp.rs, listen.rs, udp.rs, skb.rs
    src/gate.rs           Phase-0 gate probes (built only with --features gate)
  receptord-logic/        pure, host-testable logic shared with sensors (lib.rs, tests.rs)
cmd/
  receptord/              node agent binary: flags, in-cluster client, signal handling
  nucleusd/               control plane binary: flags, mTLS/plaintext gRPC, HTTP API
  receptorctl/            local CLI querying receptord's read-only diagnostic Unix socket
deploy/
  dev/Dockerfile          dev container (Go, Rust nightly, bpf-linker, bpftool, protoc)
  images/                 receptord.Dockerfile, nucleusd.Dockerfile
  k8s/
    kustomization.yaml    default entry point referencing base/ (mTLS CSR auto-rotation)
    base/                 namespace, nucleusd StatefulSet, receptord DaemonSet, NetworkPolicy
    overlays/insecure/    dev-only plaintext overlay switching both daemons to --insecure
  matrix/                 Lima VM definitions for the kernel matrix
docs/
  SRS.md                  software requirements specification
  phase0-gate.md          kernel matrix results and toolchain verification findings
  mvp-e2e-results.md      runbook and result slots for make e2e and make bench
  superpowers/plans/      implementation plans
  autonoma/               user, developer, and reference documentation
internal/
  abi/                    Go mirror of the binary contract, map inventory, and program whitelist
  agent/                  receptord main loop: startup, health probes, flow map sizing, directives, self-health
  batch/                  converts harvested windows into ReceptorTelemetryBatch messages, applies filters, splits at 256 KiB
  bpfload/                parses, validates, injects config, populates drop reasons, loads and attaches programs
  bpfobj/                 committed BPF objects embedded with go:embed
  certrot/                kubelet-style CA, server cert rotation, and certificates.k8s.io/v1 CSR signer/client
  cgroups/                cgroup ID to path resolver, Linux inotify watcher (watch_linux.go), path parser, resource deltas
  diag/                   read-only diagnostic HTTP API over a local Unix domain socket and its client
  gate/                   Phase-0 gate tests and CO-RE relocation counter
  harvest/                epoch flip and batch drain, per-CPU reduction, ring buffer reader
  kernlayout/             resolves KernelLayout and skb_drop_reason codes (dropreason.go) from kernel BTF
  nucleus/                nucleusd gRPC ingest, TLS failure logging, in-memory store, JSON views, HTTP, Prometheus metrics
  podmeta/                node-scoped pod informer mapping pod UID to namespace, pod name, and container names
  sensors/                privileged tests exercising the production sensors (tests only)
  tlsconf/                TLS 1.3 mTLS config, live certificate reloading, and tlstest/ PKI helpers
  transport/              bounded batch queue and reconnecting gRPC stream client
proto/autonoma/v1/telemetry.proto   wire protocol definition
scripts/
  gen-certs.sh            openssl mTLS certificate generator and k3d Secret helper
  e2e-k3d.sh              make e2e
  bench-k3d.sh            make bench
  matrix.sh               make matrix
test/
  e2e/                    e2e workload (namespace e2e: refuser pod and Service, e2e-client pod)
  bench/                  benchmark workload (namespace bench: nginx and fortio)
```

Git ignores local build and run directories (`.gitignore`): `.ebpf-build/`
(outputs from `make ebpf` and `make ebpf-verify`), `.matrix/` (matrix binaries,
logs, and results), `.bench/` (benchmark runs), `bin/` (`make build`), and
`bpf/target/`.

`.dockerignore` uses an allow-list so only `go.mod`, `go.sum`, `api/`, `cmd/`,
`internal/`, and `bpf/` (excluding Cargo `target` directories) enter the Docker
build context.
